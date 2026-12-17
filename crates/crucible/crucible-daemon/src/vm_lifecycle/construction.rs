//! Ordered production lifecycle assembly and rollback-safe owner admission.
//!
//! Construction validates the source and restore basis ([`hydration`]),
//! launches or adopts each node ([`node_assembly`]), assembles scheduler and
//! fault continuations ([`scheduler_and_faults`]), then transfers the complete
//! resource set into [`ProductionVmLifecycleLoop`].

use super::*;

mod branch_sequence;
mod hydration;
mod node_assembly;
mod node_launch_config;
mod scheduler_and_faults;

#[cfg(test)]
pub(super) use branch_sequence::validate_configured_branch_sequence;
#[cfg(test)]
pub(super) use hydration::hydrate_checkpoint_signal_artifacts;
pub(super) use scheduler_and_faults::shared_multi_node_fault_coordinators_active;

#[cfg(test)]
use hydration::{
    hydrate_checkpoint_event_log_dependencies, validate_restored_fault_replay_alignment,
};

#[cfg(test)]
#[path = "construction_tests.rs"]
mod tests;

pub(super) fn build_production_vm_lifecycle_loop_with_restore(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    restore_checkpoint: Option<ProductionVmExactCheckpointSet>,
    mut node_launcher: Box<dyn ProductionVmNodeLauncher>,
    mut hot_fork_restore: Option<ProductionVmHotForkRestore>,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError> {
    let mut basis = hydration::prepare_construction_basis(
        scenario,
        source,
        config,
        restore_checkpoint,
        hot_fork_restore.as_ref(),
    )?;

    let mut assembled = node_assembly::assemble_and_launch_nodes(
        scenario,
        source,
        config,
        &mut basis,
        &mut hot_fork_restore,
        &mut node_launcher,
    )?;

    let wired = scheduler_and_faults::wire_scheduler_and_faults(
        scenario,
        source,
        config,
        &mut basis,
        &mut assembled,
        &mut hot_fork_restore,
    )?;

    let restore_checkpoint = basis.restore_checkpoint;
    let mut lifecycle = ProductionVmLifecycleLoop {
        arena: RunArena {
            trigger_state: restore_checkpoint
                .as_ref()
                .map_or_else(EventGraphState::default, |checkpoint| {
                    checkpoint.trigger_state.clone()
                }),
            assertion_evaluator: HostAssertionEvaluator::new(source.properties())
                .with_world_white_box_policies(source.world()),
            terminal_verdict: restore_checkpoint
                .as_ref()
                .and_then(|checkpoint| checkpoint.terminal_verdict.clone()),
            checkpoint_terminal_cause: restore_checkpoint
                .as_ref()
                .and_then(|checkpoint| checkpoint.terminal_cause.clone()),
            initial_lifecycle_observations_pending: restore_checkpoint
                .as_ref()
                .is_none_or(|checkpoint| checkpoint.initial_lifecycle_observations_pending),
            branch: wired.active_branch,
            continuation_branches: wired.continuation_branches,
            signal_fault_branches: wired.signal_fault_branches,
            promote_signal_fault_campaign_choices: false,
            failed_host_io: wired.failed_host_io,
            fault_runtime: wired.fault_runtime,
            fault_replay_installed: wired.fault_replay_installed,
            fault_search_overrides_installed: wired.fault_search_overrides_installed,
            node_service_states: assembled.node_service_states,
            recorded_controls: restore_checkpoint.as_ref().map_or_else(
                || Arc::new(Vec::new()),
                |checkpoint| Arc::new(checkpoint.recorded_controls.clone()),
            ),
        },
        inputs: RunInputs {
            scenario: scenario.clone(),
            source: source.clone(),
            config: config.clone(),
            trigger_world: source.world().clone(),
            block_bindings: assembled.block_bindings,
            ninep_bindings: assembled.ninep_bindings,
            immutable_root_images: assembled.immutable_root_images,
            signal_artifact_objects: wired.signal_artifact_objects,
        },
        authority: RunAuthority {
            inner: wired.inner,
            block_devices: wired.block_devices,
            node_run_directories: assembled.node_run_directories,
            node_generations: assembled.node_generations,
            node_leases: assembled.node_leases,
            node_lease_cleanup_failed: false,
            lifecycle_journal: basis.lifecycle_journal,
            lifecycle_persistence: LifecycleStatePersistence::new(basis.run_directory.path())
                .map_err(loop_factory_error)?,
            run_manifest: basis.run_manifest,
            debug_backend_paths: assembled.debug_backend_paths,
            debug_gateway: None,
            debug_attach: None,
            debug_gateway_teardown_required: false,
            indeterminate_debug_candidate: None,
            node_launcher,
            ram_paging: basis.ram_paging,
            _run_directory: basis.run_directory,
            retained_hot_fork_disk_owners: assembled
                .retained_hot_fork_disk_files
                .into_iter()
                .map(|file| Box::new(file) as Box<dyn Send>)
                .collect(),
            retained_resource_owners: Vec::new(),
            hot_fork_backing_files: assembled.hot_fork_backing_files,
        },
        caches: RunCaches {
            trigger_graph: wired.trigger_graph,
            assertion_oracle: BlackBoxHostOracle,
            launch_configs: assembled.launch_configs,
            node_indexes: assembled.node_indexes,
            checkpoint_targets: basis.checkpoint_targets,
            exact_ram_parents: wired.exact_ram_parents,
            repository_exact_ram_rebase: wired.repository_exact_ram_rebase,
            debug_runtime_evidence: Vec::new(),
            ram_snapshot_manifests: BTreeMap::new(),
            ram_paging_stats: basis.ram_paging_stats,
            last_settled_trigger_key: None,
            #[cfg(test)]
            trigger_settle_evaluations: 0,
        },
        transients: RunTransients {
            runtime_progress: runtime::progress::RuntimeProgress::from_environment(),
            pending_live_network_prefix: None,
            pending_held_host_outcomes: None,
            storage_fault_observations: wired.storage_fault_observations,
            storage_choice_pause: wired.storage_choice_pause,
        },
    };

    if let Some(checkpoint) = &restore_checkpoint {
        let prefix = lifecycle
            .authority
            .inner
            .loop_impl()
            .condition_event_log_prefix();
        if let Err(error) = checkpoint
            .assertion_state
            .restore_into(&mut lifecycle.arena.assertion_evaluator, prefix)
        {
            let cleanup = QuantumLoop::shutdown(&mut lifecycle);
            return Err(loop_factory_error(format!(
                "restore host assertion continuation: {error}; lifecycle cleanup: {}",
                cleanup.map_or_else(
                    |failure| failure.to_string(),
                    |_: Vec<_>| String::from("reaped and released")
                )
            )));
        }
        lifecycle.arena.trigger_state.sync_observed_prefix(prefix);
    }
    if let Err(error) = lifecycle.capture_debug_runtime_evidence() {
        let cleanup = QuantumLoop::shutdown(&mut lifecycle);
        return Err(loop_factory_error(format!(
            "capture initial debugger runtime evidence: {error}; lifecycle cleanup: {}",
            cleanup.map_or_else(
                |failure| failure.to_string(),
                |_: Vec<_>| String::from("reaped and released")
            )
        )));
    }
    Ok(lifecycle)
}
