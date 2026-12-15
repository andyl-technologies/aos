//! Per-node QEMU launch, hot-fork adoption, boundary authentication, and manifest persistence.
//!
//! This module owns Phase 2 of production lifecycle construction: driving the
//! per-node loop, delegating launch configuration to [`super::node_launch_config`],
//! launching or adopting each QEMU node, verifying its primed/restored
//! instruction boundary and execution fingerprint, and persisting process
//! ownership into the run manifest.

use super::hydration::PreparedConstructionBasis;
use super::node_launch_config::NodeLaunchBuildInput;
use super::*;

/// Complete set of launched or adopted QEMU nodes and their associated host
/// bindings and containment handles.
pub(super) struct AssembledNodes {
    pub(super) backends: QemuNodeSet,
    pub(super) launch_configs: BTreeMap<NodeId, QemuLiveNodeStepGateConfig>,
    pub(super) block_bindings: BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    pub(super) ninep_bindings: BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    pub(super) node_indexes: BTreeMap<NodeId, usize>,
    pub(super) node_run_directories: BTreeMap<NodeId, PathBuf>,
    pub(super) node_generations: BTreeMap<NodeId, u64>,
    pub(super) node_leases: BTreeMap<NodeId, Box<dyn ProductionVmNodeLease>>,
    pub(super) node_service_states: BTreeMap<NodeId, ProductionNodeServiceState>,
    pub(super) immutable_root_images: BTreeMap<NodeId, ContentHash>,
    pub(super) retained_hot_fork_disk_files: Vec<std::fs::File>,
    pub(super) hot_fork_backing_files:
        BTreeMap<NodeId, Vec<hot_fork::disk_basis::ImmutableHotForkBackingFile>>,
    pub(super) debug_backend_paths: BTreeMap<NodeId, PathBuf>,
    pub(super) repository_parent_targets: BTreeMap<NodeId, QmpCheckpointIdentity>,
    pub(super) initial_ticks: u64,
}

pub(super) struct NodeLaunchContext<'a> {
    pub(super) scenario: &'a ScenarioDef,
    pub(super) source: &'a ScenarioDefForm,
    pub(super) config: &'a ProductionVmLifecycleConfig,
    pub(super) basis: &'a mut PreparedConstructionBasis,
    pub(super) hot_fork_restore: &'a mut Option<ProductionVmHotForkRestore>,
    node_launcher: &'a mut Box<dyn ProductionVmNodeLauncher>,
    repository_restore: Option<RepositoryExactRestoreAuthority>,
    pub(super) state: AssembledNodes,
    observed_initial_ticks: Option<u64>,
}

struct PreparedNodeLaunch {
    vm_id: NodeId,
    index: usize,
    node_directory: PathBuf,
    generation: u64,
    service_state: ProductionNodeServiceState,
    launch: QemuLiveNodeStepGateConfig,
    qemu_executable: PathBuf,
    root_image: PathBuf,
    repository_parent_identity: Option<QmpCheckpointIdentity>,
    hot_fork_expected_time: Option<VirtualTime>,
    hot_fork_adoption: Option<ProductionVmHotForkNodeAdoption>,
}

/// Validates, configures, launches or adopts, and registers every VM node in
/// the scenario world.
pub(super) fn assemble_and_launch_nodes<'a>(
    scenario: &'a ScenarioDef,
    source: &'a ScenarioDefForm,
    config: &'a ProductionVmLifecycleConfig,
    basis: &'a mut PreparedConstructionBasis,
    hot_fork_restore: &'a mut Option<ProductionVmHotForkRestore>,
    node_launcher: &'a mut Box<dyn ProductionVmNodeLauncher>,
) -> Result<AssembledNodes, LifecycleApiError> {
    let repository_restore = basis
        .restore_checkpoint
        .as_mut()
        .and_then(|checkpoint| checkpoint.repository_restore.take());

    let mut ctx = NodeLaunchContext {
        scenario,
        source,
        config,
        basis,
        hot_fork_restore,
        node_launcher,
        repository_restore,
        state: AssembledNodes {
            backends: QemuNodeSet::new(),
            launch_configs: BTreeMap::new(),
            block_bindings: BTreeMap::new(),
            ninep_bindings: BTreeMap::new(),
            node_indexes: BTreeMap::new(),
            node_run_directories: BTreeMap::new(),
            node_generations: BTreeMap::new(),
            node_leases: BTreeMap::new(),
            node_service_states: BTreeMap::new(),
            immutable_root_images: BTreeMap::new(),
            retained_hot_fork_disk_files: Vec::new(),
            hot_fork_backing_files: BTreeMap::new(),
            debug_backend_paths: BTreeMap::new(),
            repository_parent_targets: BTreeMap::new(),
            initial_ticks: 0,
        },
        observed_initial_ticks: None,
    };

    let nodes = source.world().vm_nodes();
    for (index, vm) in nodes.iter().enumerate() {
        let prepared = ctx.prepare_node_launch(index, vm)?;
        ctx.launch_and_register_node(prepared)?;
    }

    if ctx.hot_fork_restore.as_ref().is_some_and(|restore| {
        !restore.expected_times.is_empty()
            || !restore.adoptions.is_empty()
            || !restore.immutable_root_images.is_empty()
            || !restore.disk_bases.is_empty()
            || !restore.block_bindings.is_empty()
            || !restore.ninep_bindings.is_empty()
    }) {
        return Err(loop_factory_error(
            "hot-fork lifecycle retained unconsumed child-world state",
        ));
    }

    ctx.state.initial_ticks = ctx.observed_initial_ticks.unwrap_or_default();
    if ctx.basis.restore_checkpoint.is_none()
        && ctx.config.run_ceiling_ticks <= ctx.state.initial_ticks
    {
        return Err(loop_factory_error(format!(
            "QEMU run ceiling {} does not exceed primed boundary {}",
            ctx.config.run_ceiling_ticks, ctx.state.initial_ticks
        )));
    }

    Ok(ctx.state)
}

impl<'a> NodeLaunchContext<'a> {
    fn prepare_node_launch(
        &mut self,
        index: usize,
        vm: &crucible_engine::model::WorldNode,
    ) -> Result<PreparedNodeLaunch, LifecycleApiError> {
        let guest_assets = self.basis.resolved_guest_assets[index].clone();
        let node_directory = self
            .basis
            .run_directory
            .path()
            .join(format!("node-{index}"));
        let hot_fork_expected_time = self
            .hot_fork_restore
            .as_mut()
            .and_then(|restore| restore.expected_times.remove(&vm.id));
        let hot_fork_adoption = self
            .hot_fork_restore
            .as_mut()
            .and_then(|restore| restore.adoptions.remove(&vm.id));
        let hot_fork_immutable_root = self
            .hot_fork_restore
            .as_mut()
            .and_then(|restore| restore.immutable_root_images.remove(&vm.id));
        let hot_fork_disk_basis = self
            .hot_fork_restore
            .as_mut()
            .and_then(|restore| restore.disk_bases.remove(&vm.id));

        let immutable_root_image = if self.hot_fork_restore.is_some()
            && let Some(basis) = hot_fork_disk_basis.as_ref()
            && basis.matches_large_boot_image_path(&guest_assets.root_image)
        {
            validate_hot_fork_guest_assets_with_authenticated_boot(
                vm,
                &guest_assets.kernel,
                &guest_assets.root_image,
                basis.boot_content(),
            )?
        } else {
            validate_guest_assets_and_hash_root(
                vm,
                &guest_assets.kernel,
                &guest_assets.root_image,
                guest_assets.authenticated_root_image_hash,
            )?
        };

        let restored_service_state = self
            .basis
            .restore_checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.node_service_states.get(&vm.id))
            .copied();
        let has_restore_target = self
            .basis
            .restore_checkpoint
            .as_ref()
            .is_some_and(|checkpoint| checkpoint.targets.contains_key(&vm.id));
        if self.basis.restore_checkpoint.is_some()
            && !has_restore_target
            && hot_fork_adoption.is_none()
            && restored_service_state != Some(ProductionNodeServiceState::PermanentlyFailed)
        {
            return Err(loop_factory_error(format!(
                "production restore has no exact or hot-fork target for `{}`",
                vm.id.name
            )));
        }

        let repository_parent_identity =
            self.authenticate_exact_restore_target(vm, immutable_root_image)?;
        self.authenticate_hot_fork_disk_basis(
            vm,
            immutable_root_image,
            hot_fork_immutable_root,
            hot_fork_disk_basis,
        )?;
        self.state
            .immutable_root_images
            .insert(vm.id.clone(), immutable_root_image);

        let generation = self
            .basis
            .restore_checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.node_generations.get(&vm.id))
            .copied()
            .unwrap_or(1);
        let qemu_executable = production_qemu_executable(&self.config.executable, vm.arch);
        let launch = self.build_launch_config(NodeLaunchBuildInput {
            index,
            vm,
            guest_assets: &guest_assets,
            qemu_executable: &qemu_executable,
            node_directory: &node_directory,
            generation,
            restored_service_state,
        })?;

        self.state
            .launch_configs
            .insert(vm.id.clone(), launch.clone());
        self.state.node_indexes.insert(vm.id.clone(), index);
        self.state
            .node_run_directories
            .insert(vm.id.clone(), node_directory.clone());
        let service_state = restored_service_state.unwrap_or(ProductionNodeServiceState::Running);
        self.state
            .node_generations
            .insert(vm.id.clone(), generation);
        self.state
            .node_service_states
            .insert(vm.id.clone(), service_state);

        Ok(PreparedNodeLaunch {
            vm_id: vm.id.clone(),
            index,
            node_directory,
            generation,
            service_state,
            launch,
            qemu_executable,
            root_image: guest_assets.root_image.clone(),
            repository_parent_identity,
            hot_fork_expected_time,
            hot_fork_adoption,
        })
    }

    fn launch_and_register_node(
        &mut self,
        prepared: PreparedNodeLaunch,
    ) -> Result<(), LifecycleApiError> {
        let PreparedNodeLaunch {
            vm_id,
            index,
            node_directory,
            generation,
            service_state,
            launch,
            qemu_executable,
            root_image,
            repository_parent_identity,
            hot_fork_expected_time,
            hot_fork_adoption,
        } = prepared;

        let restore_target = self
            .basis
            .restore_checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.targets.get(&vm_id));
        let crash_detector = format!("lifecycle-{}-generation-{generation}", vm_id.name);
        let preparation = match restore_target {
            Some(_) => ProductionVmNodePreparationKind::Exact,
            None => ProductionVmNodePreparationKind::Fresh {
                qemu_executable: &qemu_executable,
                root_image: &root_image,
            },
        };

        let exact_admission = if let Some(target) = restore_target {
            let snapshot = target.snapshot.clone();
            let authority = self.repository_restore.as_mut().ok_or_else(|| {
                loop_factory_error("exact restore has no repository target authority")
            })?;
            let admission = authority.take_node_admission(
                &vm_id,
                snapshot,
                restored_node_paused(service_state)?,
            )?;
            if let Some(expected) = repository_parent_identity {
                let (checkpoint, target, frontier) = admission
                    .basis
                    .target
                    .final_ram_layer_identity()
                    .ok_or_else(|| {
                        loop_factory_error(format!(
                            "repository restore for `{}` has no authenticated RAM layer",
                            vm_id.name
                        ))
                    })?;
                if QmpCheckpointIdentity::new(checkpoint, target, frontier) != expected {
                    return Err(loop_factory_error(format!(
                        "repository RAM parent for `{}` differs from its authenticated execution boundary",
                        vm_id.name
                    )));
                }
            }
            Some(admission)
        } else {
            None
        };

        let launched = if let Some(adoption) = hot_fork_adoption {
            if restore_target.is_some()
                || service_state == ProductionNodeServiceState::PermanentlyFailed
                || hot_fork_expected_time.is_none()
            {
                return Err(loop_factory_error(format!(
                    "hot-fork child for `{}` conflicts with its restore state",
                    vm_id.name
                )));
            }
            let (process, node, lease, run_directory) = adoption.into_parts();
            if lease.identity().node() != &vm_id || lease.identity().generation() != generation {
                return Err(loop_factory_error(format!(
                    "hot-fork child lease for `{}` changed before adoption",
                    vm_id.name
                )));
            }
            Ok((
                ProductionVmNodeLaunch {
                    node,
                    lease,
                    run_directory,
                },
                Some(process),
            ))
        } else {
            match (exact_admission, service_state) {
                (
                    Some(admission),
                    ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff,
                ) => launch_production_node_generation(
                    self.node_launcher.as_mut(),
                    ProductionVmNodeLaunchBasis::new(&launch, &node_directory, &vm_id, generation),
                    &crash_detector,
                    preparation,
                    ProductionVmNodeLaunchKind::Exact(Box::new(admission)),
                )
                .map(|launch| (launch, None)),
                (Some(_), ProductionNodeServiceState::PermanentlyFailed) => {
                    return Err(loop_factory_error(format!(
                        "exact checkpoint for permanently failed node `{}` unexpectedly contains a live process target",
                        vm_id.name
                    )));
                }
                (None, ProductionNodeServiceState::PermanentlyFailed) => return Ok(()),
                (None, _) => launch_production_node_generation(
                    self.node_launcher.as_mut(),
                    ProductionVmNodeLaunchBasis::new(&launch, &node_directory, &vm_id, generation),
                    &format!("lifecycle-{}", vm_id.name),
                    preparation,
                    ProductionVmNodeLaunchKind::Fresh,
                )
                .map(|launch| (launch, None)),
            }
        };

        let (mut launched, adopted_process) = launched?;
        if index == 0
            && let Some(evidence) = self.basis.bounded_scheduler_preemption.take()
        {
            launched
                .node_mut()
                .enable_bounded_scheduler_preemption(evidence);
        }

        let launched =
            self.verify_launched_node_boundary(&vm_id, launched, hot_fork_expected_time)?;
        let (launched, process_identity) =
            capture_and_verify_process_identity(&vm_id, launched, adopted_process.as_ref())?;

        if let Some(identity) = repository_parent_identity
            && self
                .state
                .repository_parent_targets
                .insert(vm_id.clone(), identity)
                .is_some()
        {
            let _ = launched.quarantine_and_finish();
            return Err(loop_factory_error(
                "authenticated repository restore repeated a QEMU parent target",
            ));
        }

        let launched_run_directory = launched.run_directory().to_path_buf();
        self.state
            .node_run_directories
            .insert(vm_id.clone(), launched_run_directory.clone());
        self.state.launch_configs.insert(
            vm_id.clone(),
            launch.with_run_directory(&launched_run_directory),
        );
        if self.state.debug_backend_paths.contains_key(&vm_id) {
            self.state.debug_backend_paths.insert(
                vm_id.clone(),
                private_backend_gdbstub_path(&launched_run_directory),
            );
        }
        let (backend, lease) = launched.into_parts();
        if self.state.backends.insert(vm_id.clone(), backend).is_some() {
            return Err(loop_factory_error(format!(
                "duplicate QEMU node identity `{}`",
                vm_id.name
            )));
        }
        if self
            .state
            .node_leases
            .insert(vm_id.clone(), lease)
            .is_some()
        {
            return Err(loop_factory_error(format!(
                "duplicate QEMU node lease identity `{}`",
                vm_id.name
            )));
        }

        self.basis
            .run_manifest
            .processes
            .insert_reserved(vm_id.name.clone(), process_identity)
            .map_err(|()| loop_factory_error("initial QEMU process reservation was exhausted"))?;
        if let Err(error) = persist_run_state_atomic(
            &self
                .basis
                .run_directory
                .path()
                .join(PRODUCTION_RUN_STATE_FILE),
            &self.basis.run_manifest,
            &self.basis.lifecycle_journal,
            self.source.plan().fault_signals().resource_limits(),
            0,
            0,
        ) {
            let backend_cleanup = self.state.backends.shutdown();
            let lease_cleanup = if backend_cleanup.is_ok() {
                let nodes = self.state.node_leases.keys().cloned().collect::<Vec<_>>();
                finish_reaped_node_lease_map(
                    &self.state.node_generations,
                    &mut self.state.node_leases,
                    &nodes,
                )
            } else {
                Ok(())
            };
            let launcher_cleanup = if backend_cleanup.is_ok() && lease_cleanup.is_ok() {
                self.node_launcher.finish()
            } else {
                Ok(())
            };
            return Err(loop_factory_error(format!(
                "persist initial QEMU process ownership: {error}; backend cleanup: {}; generation-lease cleanup: {}; launcher cleanup: {}",
                backend_cleanup
                    .map_or_else(|failure| failure.to_string(), |()| String::from("reaped")),
                lease_cleanup.map_or_else(
                    |failure| failure.to_string(),
                    |()| String::from("released or retained")
                ),
                launcher_cleanup
                    .map_or_else(|failure| failure.to_string(), |()| String::from("released"))
            )));
        }
        #[cfg(any(test, feature = "test-support"))]
        if adopted_process.is_some() {
            hot_fork::record_hot_fork_adoption_for_test();
        }
        Ok(())
    }

    fn verify_launched_node_boundary(
        &mut self,
        vm_id: &NodeId,
        mut launched: ProductionVmNodeLaunch,
        hot_fork_expected_time: Option<VirtualTime>,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        let restore_target = self
            .basis
            .restore_checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.targets.get(vm_id));
        let observed = SimulationBackend::now(launched.node()).ticks;
        if let Some(expected_time) = hot_fork_expected_time {
            if expected_time.ticks != observed {
                let _ = launched.quarantine_and_finish();
                return Err(loop_factory_error(format!(
                    "hot-fork QEMU node `{}` resumed at unauthenticated instruction boundary {observed}",
                    vm_id.name
                )));
            }
        } else if let Some(target) = restore_target {
            let restored_configuration = self
                .basis
                .restore_checkpoint
                .as_ref()
                .map(|checkpoint| checkpoint.configuration.id());
            if Some(target.configuration.id()) != restored_configuration
                || target.counter != observed
            {
                let _ = launched.quarantine_and_finish();
                return Err(loop_factory_error(format!(
                    "QEMU node `{}` restored at unauthenticated instruction boundary {observed}",
                    vm_id.name
                )));
            }
            let Some(expected_fingerprint) = self
                .basis
                .restore_checkpoint
                .as_ref()
                .and_then(|checkpoint| checkpoint.fault_checkpoint.as_ref())
                .and_then(|checkpoint| checkpoint.qemu_fingerprint(vm_id))
            else {
                let _ = launched.quarantine_and_finish();
                return Err(loop_factory_error(format!(
                    "exact checkpoint for `{}` has no authenticated QEMU fingerprint",
                    vm_id.name
                )));
            };
            let restored_fingerprint = match launched.node_mut().execution_fingerprint() {
                Ok(fingerprint) => fingerprint.hash,
                Err(error) => {
                    let _ = launched.quarantine_and_finish();
                    return Err(loop_factory_error(format!(
                        "read restored QEMU fingerprint for `{}`: {error}",
                        vm_id.name
                    )));
                }
            };
            if restored_fingerprint != expected_fingerprint {
                let _ = launched.quarantine_and_finish();
                return Err(loop_factory_error(format!(
                    "QEMU node `{}` restored with an unauthenticated execution fingerprint: expected {}, observed {}",
                    vm_id.name,
                    expected_fingerprint.to_hex(),
                    restored_fingerprint.to_hex(),
                )));
            }
        } else if self
            .observed_initial_ticks
            .is_some_and(|initial| initial != observed)
        {
            let _ = launched.quarantine_and_finish();
            return Err(loop_factory_error(format!(
                "QEMU node `{}` primed at {observed}, expected {}",
                vm_id.name,
                self.observed_initial_ticks.unwrap_or_default()
            )));
        }
        if restore_target.is_none() && hot_fork_expected_time.is_none() {
            self.observed_initial_ticks.get_or_insert(observed);
        }
        Ok(launched)
    }
}

fn capture_and_verify_process_identity(
    vm_id: &NodeId,
    launched: ProductionVmNodeLaunch,
    adopted_process: Option<&QemuProcessIdentity>,
) -> Result<(ProductionVmNodeLaunch, QemuProcessIdentity), LifecycleApiError> {
    let process_identity = match launched.node().process_identity() {
        Ok(identity) => identity,
        Err(error) => {
            let containment = launched.quarantine_and_finish();
            return Err(loop_factory_error(format!(
                "capture initial QEMU identity for `{}`: {error}; process containment: {}",
                vm_id.name,
                containment.map_or_else(
                    |failure| failure.to_string(),
                    |()| String::from("reaped and lease released")
                )
            )));
        }
    };
    if adopted_process.is_some_and(|expected| expected != &process_identity) {
        let containment = launched.quarantine_and_finish();
        return Err(loop_factory_error(format!(
            "adopted hot-fork QEMU process for `{}` changed before lifecycle publication; process containment: {}",
            vm_id.name,
            containment.map_or_else(
                |failure| failure.to_string(),
                |()| String::from("reaped and lease released")
            )
        )));
    }
    Ok((launched, process_identity))
}
