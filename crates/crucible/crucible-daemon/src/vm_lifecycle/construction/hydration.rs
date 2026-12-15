//! Pre-launch validation, checkpoint DAG hydration, and run-directory setup.
//!
//! This module owns Phase 1 of production lifecycle construction: authenticating
//! restore checkpoints, validating host fault registries and per-node initrds,
//! hydrating checkpoint event-log and signal-artifact dependencies, and
//! preparing the run directory and RAM-paging budget before any QEMU process
//! launches.

use crucible_engine::model::{DagStore, DagStoreError};

use crate::vm_lifecycle::quantum_loop::ExactCheckpointPublicationState;

use super::branch_sequence::{
    configured_branches, first_configured_branch, validate_configured_branch_sequence,
};
use super::*;

/// Content-addressed [`DagStore`] overlay serving immutable pre-authenticated
/// checkpoint objects directly from shared memory for hot-fork children while
/// persisting newly appended objects to the underlying local store.
#[cfg(target_os = "linux")]
struct PrehydratedDagStore {
    event_log_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    signal_artifact_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    inner: Arc<dyn DagStore>,
}

#[cfg(target_os = "linux")]
impl PrehydratedDagStore {
    fn lookup(&self, key: &ContentHash) -> Option<&Vec<u8>> {
        self.event_log_objects
            .get(key)
            .or_else(|| self.signal_artifact_objects.get(key))
    }
}

#[cfg(target_os = "linux")]
impl DagStore for PrehydratedDagStore {
    fn put(&self, bytes: &[u8]) -> Result<ContentHash, DagStoreError> {
        let key = ContentHash::from_bytes(bytes);
        if let Some(existing) = self.lookup(&key)
            && existing.as_slice() == bytes
        {
            return Ok(key);
        }
        self.inner.put(bytes)
    }

    fn get(&self, key: &ContentHash) -> Result<Vec<u8>, DagStoreError> {
        if let Some(bytes) = self.lookup(key) {
            let actual = ContentHash::from_bytes(bytes);
            if actual != *key {
                return Err(DagStoreError::ContentMismatch {
                    expected: *key,
                    actual,
                });
            }
            return Ok(bytes.clone());
        }
        self.inner.get(key)
    }

    fn exists(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        if self.lookup(key).is_some() {
            return Ok(true);
        }
        self.inner.exists(key)
    }

    fn delete(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        self.inner.delete(key)
    }
}

/// Validated pre-launch construction context transferred to node assembly and
/// scheduler wiring.
pub(super) struct PreparedConstructionBasis {
    pub(super) restore_checkpoint: Option<ProductionVmExactCheckpointSet>,
    pub(super) host_fault_manifests: HostFaultAdapterManifests,
    pub(super) checkpoint_dag: Arc<dyn DagStore>,
    pub(super) resolved_guest_assets: Vec<ResolvedVmGuestAssets>,
    pub(super) cold_branches: Vec<ProductionVmBranchConfig>,
    pub(super) bounded_scheduler_preemption:
        Option<crucible_qemu_host::BoundedSchedulerPreemptionEvidenceClaim>,
    pub(super) run_directory: ProductionRunDirectory,
    pub(super) run_manifest: ProductionRunManifest,
    pub(super) lifecycle_journal: ProductionLifecycleJournal,
    pub(super) checkpoint_targets: BTreeMap<ContentHash, ExactCheckpointPublicationState>,
    pub(super) launch_seed: u64,
    pub(super) campaign_marker_parking: bool,
    pub(super) ram_paging: Option<ram_paging::ProductionVmRamPagingAuthority>,
    pub(super) ram_paging_stats: ram_paging::ProductionVmRamPagingStats,
}

/// Validates every pre-launch configuration invariant, hydrates checkpoint
/// event-log dependencies, and allocates run-scoped host directories and RAM
/// permits.
pub(super) fn prepare_construction_basis(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    mut restore_checkpoint: Option<ProductionVmExactCheckpointSet>,
    hot_fork_restore: Option<&ProductionVmHotForkRestore>,
) -> Result<PreparedConstructionBasis, LifecycleApiError> {
    if !cfg!(target_os = "linux") {
        return Err(loop_factory_error(
            "production local-QEMU lifecycle requires a Linux host",
        ));
    }

    // Hot-fork restores already arrive from an authenticated `FrozenRun`;
    // only standalone exact-checkpoint restores need the freeze/thaw check.
    if hot_fork_restore.is_none()
        && let Some(checkpoint) = restore_checkpoint.take()
    {
        let frozen = checkpoint.into_frozen_run().map_err(|error| {
            loop_factory_error(format!(
                "freeze authenticated exact checkpoint before restore: {error}"
            ))
        })?;
        restore_checkpoint = Some(
            ProductionVmExactCheckpointSet::from_frozen_run(frozen).map_err(|error| {
                loop_factory_error(format!(
                    "restore authenticated exact checkpoint from frozen run: {error}"
                ))
            })?,
        );
    }

    validate_branch_and_replay_config(scenario, config, restore_checkpoint.is_some())?;
    let host_fault_manifests = build_host_fault_manifests()?;
    let checkpoint_dag = prepare_checkpoint_dag(
        scenario,
        config,
        restore_checkpoint.as_ref(),
        hot_fork_restore.is_some(),
    )?;

    let nodes = source.world().vm_nodes();
    validate_node_guest_asset_keys(source.world(), config)?;
    // Resolve and validate per-node guest assets (including store fallback and
    // initrds) before launching any VM.
    let mut resolved_guest_assets = Vec::with_capacity(nodes.len());
    for vm in nodes {
        let authenticated_root = hot_fork_restore
            .and_then(|restore| restore.disk_bases.get(&vm.id))
            .and_then(|basis| {
                let candidate_root = config
                    .node_guest_assets
                    .get(&vm.id)
                    .and_then(|o| o.root_image.as_deref())
                    .or_else(|| {
                        config
                            .guest_assets
                            .get(&vm.arch)
                            .map(|a| a.root_image.as_path())
                    })?;
                basis
                    .matches_large_boot_image_path(candidate_root)
                    .then_some((candidate_root, basis.boot_content()))
            });
        resolved_guest_assets.push(resolve_guest_assets_for_vm_with_authenticated_root(
            vm,
            config,
            authenticated_root,
        )?);
    }

    let cold_branches = configured_branches(config).cloned().collect::<Vec<_>>();
    validate_configured_branch_sequence(scenario, &cold_branches)?;
    validate_app_random_branch_replay_config(nodes, config)?;
    validate_restored_selectable_nodes(source, nodes, restore_checkpoint.as_ref())?;
    validate_world_and_runtime_bounds(nodes, config)?;

    let bounded_scheduler_preemption =
        config
            .claim_bounded_scheduler_preemption()
            .map_err(|error| {
                loop_factory_error(format!(
                    "claim bounded scheduler-preemption evidence: {error}"
                ))
            })?;

    let (run_directory, mut run_manifest, lifecycle_journal) = production_run_directory(
        scenario,
        config,
        source.plan().fault_signals().resource_limits(),
    )?;
    let checkpoint_targets = checkpoint_recovery::recover_published_checkpoint_states(
        &config.run_state_root,
        scenario,
        source,
    )?;
    run_manifest
        .processes
        .try_reserve_exact(nodes.len())
        .map_err(|()| loop_factory_error("reserve initial QEMU process ownership"))?;

    let scenario_seed = scenario.seed().bytes();
    let mut launch_seed_bytes = [0_u8; 8];
    launch_seed_bytes.copy_from_slice(&scenario_seed[..8]);
    let launch_seed = u64::from_le_bytes(launch_seed_bytes);

    let network_declaration = crucible_engine::NetworkFaultSelectable::declaration()
        .map_err(|error| loop_factory_error(format!("admit network choice schema: {error}")))?;
    let declared_network = source.selectables().declaration(network_declaration.name());
    if declared_network.is_some() && declared_network != Some(&network_declaration) {
        return Err(loop_factory_error(
            "network choice declaration differs from its production schema",
        ));
    }
    let campaign_marker_parking = declared_network.is_some();

    let (ram_paging, ram_paging_stats) = prepare_ram_paging(
        config,
        run_directory.path(),
        nodes,
        restore_checkpoint.as_ref(),
    )?;

    Ok(PreparedConstructionBasis {
        restore_checkpoint,
        host_fault_manifests,
        checkpoint_dag,
        resolved_guest_assets,
        cold_branches,
        bounded_scheduler_preemption,
        run_directory,
        run_manifest,
        lifecycle_journal,
        checkpoint_targets,
        launch_seed,
        campaign_marker_parking,
        ram_paging,
        ram_paging_stats,
    })
}

fn validate_branch_and_replay_config(
    scenario: &ScenarioDef,
    config: &ProductionVmLifecycleConfig,
    restoring: bool,
) -> Result<(), LifecycleApiError> {
    if config.branch.is_some() && !config.continuation_branches.is_empty() {
        return Err(loop_factory_error(
            "single and ordered production branch configurations cannot coexist",
        ));
    }
    if first_configured_branch(config).is_some()
        && config.signal_fault_replay.as_ref().is_some_and(|replay| {
            !replay.branches().is_empty() || !replay.network_branches().is_empty()
        })
    {
        return Err(loop_factory_error(
            "raw production branch configuration cannot coexist with typed fault replay",
        ));
    }
    if let Some(replay) = &config.signal_fault_replay
        && replay.target().def.id() != scenario.id()
    {
        return Err(loop_factory_error(
            "signal-fault replay target names a different scenario",
        ));
    }
    reject_fresh_fault_replay_on_restore(restoring, config.signal_fault_replay.as_ref())
}

fn build_host_fault_manifests() -> Result<HostFaultAdapterManifests, LifecycleApiError> {
    let network_implementations = fault_implementation::network_effect_implementation_registry()
        .map_err(|error| {
            loop_factory_error(format!(
                "validate production network fault registry: {error}"
            ))
        })?;
    let storage_implementations = fault_implementation::storage_effect_implementation_registry()
        .map_err(|error| {
            loop_factory_error(format!(
                "validate production storage fault registry: {error}"
            ))
        })?;
    HostFaultAdapterManifests::from_registries(&network_implementations, &storage_implementations)
        .map_err(|error| {
            loop_factory_error(format!(
                "derive production host fault capabilities from implementations: {error}"
            ))
        })
}

fn prepare_checkpoint_dag(
    scenario: &ScenarioDef,
    config: &ProductionVmLifecycleConfig,
    restore_checkpoint: Option<&ProductionVmExactCheckpointSet>,
    is_hot_fork: bool,
) -> Result<Arc<dyn DagStore>, LifecycleApiError> {
    let base_checkpoint_dag =
        checkpoint_store::checkpoint_dag_store(&config.run_state_root, scenario.id());
    if let Some(checkpoint) = restore_checkpoint
        && (checkpoint.configuration.def.id() != scenario.id()
            || checkpoint.configuration.id()
                != checkpoint
                    .scheduler
                    .configuration_for(scenario)
                    .map_err(|error| {
                        loop_factory_error(format!(
                            "decode production scheduler checkpoint: {error}"
                        ))
                    })?
                    .id())
    {
        return Err(loop_factory_error(
            "production exact checkpoint does not match the requested scenario and scheduler configuration",
        ));
    }

    if is_hot_fork && let Some(checkpoint) = restore_checkpoint {
        let dependencies = checkpoint.scheduler.event_log_segment_dependencies();
        if dependencies.len() != checkpoint.event_log_objects.len()
            || !dependencies
                .iter()
                .all(|identity| checkpoint.event_log_objects.contains_key(identity))
        {
            return Err(loop_factory_error(
                "exact checkpoint event-log dependencies are incomplete before hot-fork restore",
            ));
        }
        return Ok(Arc::new(PrehydratedDagStore {
            event_log_objects: Arc::clone(&checkpoint.event_log_objects),
            signal_artifact_objects: Arc::clone(&checkpoint.signal_artifact_objects),
            inner: base_checkpoint_dag,
        }));
    }

    if let Some(checkpoint) = restore_checkpoint {
        hydrate_checkpoint_event_log_dependencies(
            &checkpoint.scheduler,
            &checkpoint.event_log_objects,
            base_checkpoint_dag.as_ref(),
        )?;
    }
    Ok(base_checkpoint_dag)
}

fn validate_restored_selectable_nodes(
    source: &ScenarioDefForm,
    nodes: crucible_engine::model::WorldVmNodes<'_>,
    restore_checkpoint: Option<&ProductionVmExactCheckpointSet>,
) -> Result<(), LifecycleApiError> {
    let Some(checkpoint) = restore_checkpoint else {
        return Ok(());
    };
    let expected_selectable_nodes = nodes
        .iter()
        .filter(|node| {
            checkpoint.node_service_states.get(&node.id)
                != Some(&ProductionNodeServiceState::PermanentlyFailed)
                && source
                    .selectables()
                    .guest_declarations(&node.id)
                    .next()
                    .is_some()
        })
        .map(|node| node.id.clone())
        .collect::<BTreeSet<_>>();
    if checkpoint
        .selectable_catalog_plans
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>()
        != expected_selectable_nodes
    {
        return Err(loop_factory_error(
            "production exact checkpoint selectable catalog node set differs from the scenario",
        ));
    }
    Ok(())
}

fn validate_world_and_runtime_bounds(
    nodes: crucible_engine::model::WorldVmNodes<'_>,
    config: &ProductionVmLifecycleConfig,
) -> Result<(), LifecycleApiError> {
    if nodes.is_empty() {
        return Err(loop_factory_error("scenario World has no VM nodes"));
    }
    if config.run_ceiling_ticks == 0
        || config.quantum_budget == 0
        || config.maximum_host_workers == 0
        || config.queue_capacity == 0
        || !config.queue_capacity.is_power_of_two()
        || config.max_trigger_settle_batches == 0
        || config.max_run_state_bytes == 0
        || config.max_console_observation_bytes == 0
        || config.rendezvous_interval_ticks == Some(0)
        || config.max_quantum_ticks == Some(0)
    {
        return Err(loop_factory_error(
            "production QEMU lifecycle bounds must be nonzero",
        ));
    }
    if let Err(error) = config.qmp.validate() {
        return Err(loop_factory_error(format!(
            "invalid production QEMU QMP client configuration: {error}"
        )));
    }
    if let Some(debug) = &config.debug
        && debug
            .node
            .as_ref()
            .is_some_and(|selected| !nodes.iter().any(|vm| vm.id.name == *selected))
    {
        return Err(loop_factory_error(format!(
            "debug node `{}` is not declared by the scenario World",
            debug.node.as_deref().unwrap_or_default()
        )));
    }
    if config.debug.is_some() && config.debug_gateway_executable.is_none() {
        return Err(loop_factory_error(
            "production QEMU debugging requires a standalone debugger gateway executable",
        ));
    }
    Ok(())
}

fn prepare_ram_paging(
    config: &ProductionVmLifecycleConfig,
    run_directory: &Path,
    nodes: crucible_engine::model::WorldVmNodes<'_>,
    restore_checkpoint: Option<&ProductionVmExactCheckpointSet>,
) -> Result<
    (
        Option<ram_paging::ProductionVmRamPagingAuthority>,
        ram_paging::ProductionVmRamPagingStats,
    ),
    LifecycleApiError,
> {
    let mut ram_paging = ram_paging::ProductionVmRamPagingAuthority::from_config(
        config,
        run_directory.join("ram-paging"),
    )
    .map_err(|error| loop_factory_error(format!("initialize host RAM paging policy: {error}")))?;
    if let Some(paging) = ram_paging.as_mut() {
        for vm in nodes {
            let restored_service_state = restore_checkpoint
                .and_then(|checkpoint| checkpoint.node_service_states.get(&vm.id))
                .copied();
            if restored_service_state != Some(ProductionNodeServiceState::PermanentlyFailed) {
                paging
                    .admit_live_node(&vm.id, vm.memory_mib)
                    .map_err(|error| {
                        loop_factory_error(format!(
                            "admit host RAM budget for production node `{}`: {error}",
                            vm.id.name
                        ))
                    })?;
            }
        }
    }
    let mut ram_paging_stats = ram_paging::ProductionVmRamPagingStats::default();
    if let Some(paging) = ram_paging.as_ref() {
        ram_paging_stats.observe_budget(paging.budget());
    }
    Ok((ram_paging, ram_paging_stats))
}

pub(super) fn hydrate_checkpoint_event_log_dependencies(
    scheduler: &SingleSchedulerCheckpoint,
    objects: &BTreeMap<ContentHash, Vec<u8>>,
    store: &dyn DagStore,
) -> Result<(), LifecycleApiError> {
    let dependencies = scheduler.event_log_segment_dependencies();
    if dependencies.len() != objects.len() {
        return Err(loop_factory_error(
            "exact checkpoint event-log dependency count changed before restore",
        ));
    }

    // Validate the entire authenticated set before writing into the new run.
    for identity in dependencies {
        let bytes = objects.get(identity).ok_or_else(|| {
            loop_factory_error("exact checkpoint event-log dependency is missing before restore")
        })?;
        if ContentHash::from_bytes(bytes) != *identity {
            return Err(loop_factory_error(
                "exact checkpoint event-log dependency changed before restore",
            ));
        }
    }

    for identity in dependencies {
        let bytes = objects.get(identity).ok_or_else(|| {
            loop_factory_error("exact checkpoint event-log dependency disappeared during restore")
        })?;
        let stored = store.put(bytes).map_err(|error| {
            loop_factory_error(format!(
                "rehydrate exact checkpoint event-log dependency: {error}"
            ))
        })?;
        if stored != *identity {
            return Err(loop_factory_error(
                "exact checkpoint event-log dependency changed while rehydrating",
            ));
        }
    }

    Ok(())
}

/// Validates and writes every checkpoint signal artifact into `store`.
pub(in crate::vm_lifecycle) fn hydrate_checkpoint_signal_artifacts(
    objects: &BTreeMap<ContentHash, Vec<u8>>,
    store: &dyn DagStore,
) -> Result<(), LifecycleApiError> {
    // Validate every identity before exposing any bytes to the resumed run.
    for (identity, bytes) in objects {
        if ContentHash::from_bytes(bytes) != *identity {
            return Err(loop_factory_error(
                "exact checkpoint signal artifact changed before restore",
            ));
        }
    }

    for (identity, bytes) in objects {
        let stored = store.put(bytes).map_err(|error| {
            loop_factory_error(format!(
                "rehydrate exact checkpoint signal artifact: {error}"
            ))
        })?;
        if stored != *identity {
            return Err(loop_factory_error(
                "exact checkpoint signal artifact changed while rehydrating",
            ));
        }
    }

    Ok(())
}

pub(super) fn reject_fresh_fault_replay_on_restore(
    restoring: bool,
    replay: Option<&SignalFaultCampaignReplayPlan>,
) -> Result<(), LifecycleApiError> {
    if restoring && replay.is_some_and(|replay| !replay.branches().is_empty()) {
        return Err(loop_factory_error(
            "exact-checkpoint restore cannot install a fresh signal-fault replay plan",
        ));
    }
    Ok(())
}
