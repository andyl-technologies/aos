//! Per-node QEMU launch configuration, restore-basis checks, and storage wiring.
//!
//! This module builds the [`QemuLiveNodeStepGateConfig`] for each node in the
//! scenario world, authenticating exact/hot-fork restore targets, selectable
//! catalog continuations, app-random seeds, gdbstub endpoints, and world
//! block/9p storage bindings before any QEMU child is spawned.

use super::hydration::PreparedConstructionBasis;
use super::node_assembly::NodeLaunchContext;
use super::*;

pub(super) struct NodeLaunchBuildInput<'a> {
    pub(super) index: usize,
    pub(super) vm: &'a crucible_engine::model::WorldNode,
    pub(super) guest_assets: &'a ResolvedVmGuestAssets,
    pub(super) qemu_executable: &'a Path,
    pub(super) node_directory: &'a Path,
    pub(super) generation: u64,
    pub(super) restored_service_state: Option<ProductionNodeServiceState>,
}

impl<'a> NodeLaunchContext<'a> {
    pub(super) fn authenticate_exact_restore_target(
        &self,
        vm: &crucible_engine::model::WorldNode,
        immutable_root_image: ContentHash,
    ) -> Result<Option<QmpCheckpointIdentity>, LifecycleApiError> {
        let Some(checkpoint_set) = self.basis.restore_checkpoint.as_ref() else {
            return Ok(None);
        };
        let Some(target) = checkpoint_set.targets.get(&vm.id) else {
            return Ok(None);
        };
        let fault_checkpoint = checkpoint_set.fault_checkpoint.as_ref().ok_or_else(|| {
            loop_factory_error("exact checkpoint target lost its fault continuation")
        })?;
        let fault_identity = fault_checkpoint.id();
        let fault_manifest_identity = exact_checkpoint_fault_object_identity(
            fault_checkpoint,
            self.source.plan().fault_signals().resource_limits(),
        )?;
        let snapshot_identity = exact_checkpoint_snapshot_object_identity(
            &target.snapshot,
            self.source.plan().fault_signals().resource_limits(),
        )?;
        validate_exact_checkpoint_target(
            &vm.id,
            target,
            fault_manifest_identity,
            snapshot_identity,
        )?;
        let expected = exact_ram_checkpoint_qmp_identity(ExactRamCheckpointQmpIdentityBasis {
            configuration: &target.configuration,
            immutable_backing: target.immutable_backing,
            node: &vm.id,
            counter: target.counter,
            scheduler_time: target.scheduler_time,
            checkpoint: target.snapshot.checkpoint(),
            fault_identity,
            scheduler: &checkpoint_set.scheduler,
        })
        .map_err(|error| {
            loop_factory_error(format!(
                "derive v9 exact restore identity for `{}`: {error}",
                vm.id.name
            ))
        })?;
        if let Some(exact_ram) = target.native_exact_ram()
            && QmpCheckpointIdentity::from(exact_ram.identity) != expected
        {
            return Err(loop_factory_error(format!(
                "v9 exact checkpoint identity for `{}` differs from its authenticated restore basis",
                vm.id.name
            )));
        }
        if target.immutable_backing != immutable_root_image {
            return Err(loop_factory_error(format!(
                "production exact checkpoint for `{}` names immutable backing {} but the selected root image hashes to {}",
                vm.id.name,
                target.immutable_backing.to_hex(),
                immutable_root_image.to_hex()
            )));
        }
        Ok(matches!(
            &target.materialization,
            ProductionVmExactCheckpointMaterialization::Repository
        )
        .then_some(expected))
    }

    pub(super) fn authenticate_hot_fork_disk_basis(
        &mut self,
        vm: &crucible_engine::model::WorldNode,
        immutable_root_image: ContentHash,
        hot_fork_immutable_root: Option<ContentHash>,
        hot_fork_disk_basis: Option<hot_fork::disk_basis::ProductionVmHotForkDiskBasis>,
    ) -> Result<(), LifecycleApiError> {
        if self.hot_fork_restore.is_none() {
            return Ok(());
        }
        let expected = hot_fork_immutable_root.ok_or_else(|| {
            loop_factory_error(format!(
                "hot-fork continuation has no immutable root identity for `{}`",
                vm.id.name
            ))
        })?;
        if expected != immutable_root_image {
            return Err(loop_factory_error(format!(
                "hot-fork continuation for `{}` names immutable backing {} but the retained root image hashes to {}",
                vm.id.name,
                expected.to_hex(),
                immutable_root_image.to_hex()
            )));
        }
        if let Some(basis) = hot_fork_disk_basis {
            let mut files = basis
                .reopen_current(immutable_root_image)
                .map_err(|error| {
                    loop_factory_error(format!(
                        "recheck hot-fork child disk basis for `{}`: {error}",
                        vm.id.name
                    ))
                })?;
            self.state
                .hot_fork_backing_files
                .insert(vm.id.clone(), basis.immutable_backing_chain());
            self.state.retained_hot_fork_disk_files.append(&mut files);
        } else if !cfg!(any(test, feature = "test-support")) {
            return Err(loop_factory_error(format!(
                "rooted hot-fork child `{}` has no sealed current disk basis",
                vm.id.name
            )));
        }
        Ok(())
    }

    pub(super) fn build_launch_config(
        &mut self,
        input: NodeLaunchBuildInput<'_>,
    ) -> Result<QemuLiveNodeStepGateConfig, LifecycleApiError> {
        let NodeLaunchBuildInput {
            index,
            vm,
            guest_assets,
            qemu_executable,
            node_directory,
            generation,
            restored_service_state,
        } = input;

        let kernel_cmdline_prefix = guest_assets.kernel_cmdline_prefix.as_deref();
        let kernel_cmdline = match kernel_cmdline_prefix {
            Some(prefix) if !prefix.trim().is_empty() => {
                format!("{} {}", prefix.trim(), vm.cmdline.trim())
            }
            _ => vm.cmdline.clone(),
        };
        let whitebox = production_whitebox_switch(vm.white_box);
        let mut launch = QemuLiveNodeStepGateConfig::new_with_root_image(
            qemu_executable,
            &self.config.plugin,
            &guest_assets.kernel,
            &guest_assets.root_image,
            node_directory,
        )
        .with_guest_architecture(production_guest_architecture(vm.arch))
        .with_root_image_format(guest_assets.root_image_format)
        .with_kernel_cmdline(kernel_cmdline)
        .with_vm_shape(vm.memory_mib, vm.smp_vcpus)
        .with_scenario_seed(self.basis.launch_seed)
        .with_whitebox(whitebox)
        .with_coverage(self.config.coverage)
        .with_fingerprint(crucible_qemu_host::QemuLaunchPluginSwitch::On)
        .with_queue_capacity(self.config.queue_capacity)
        .with_completion_timeout(self.config.completion_timeout)
        .with_unbounded_advance_completion(self.config.unbounded_advance_completion)
        .with_console_capture()
        .with_max_console_observation_bytes(self.config.max_console_observation_bytes)
        .with_guest_derived_code_buffer()
        .with_process_generation(generation)
        .with_fault_resource_limits(self.source.plan().fault_signals().resource_limits());

        if self.config.qmp_override {
            launch = launch.with_qmp_config(self.config.qmp);
        }

        if self.basis.campaign_marker_parking {
            if vm.white_box != crucible_engine::WhiteBoxPolicy::Enabled {
                return Err(loop_factory_error(format!(
                    "network campaign VM `{}` requires authenticated guest markers",
                    vm.id.name
                )));
            }
            launch = launch.with_campaign_marker_parking();
        }

        // Reserve the existing fixed trace ceiling before guarded admission.
        // Only the explicit diagnostic opt-in reaches the plugin child.
        let control_callback_witness = std::env::var_os("CRUCIBLE_CONTROL_CALLBACK_WITNESS")
            .as_deref()
            == Some(std::ffi::OsStr::new("1"));
        if self.basis.campaign_marker_parking
            || self.config.rr_control_boundary_trace
            || control_callback_witness
        {
            launch = launch.with_rr_control_boundary_trace();
        }

        launch = apply_fault_capabilities_and_whitebox(
            self.scenario,
            self.source,
            self.config,
            self.basis,
            launch,
            vm,
            restored_service_state,
        )?;
        if !self.source.world().links().is_empty() {
            launch = launch
                .with_shmem_network_mac(crucible_engine::deterministic_node_mac_string(&vm.id));
        }

        let restore_target = self
            .basis
            .restore_checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.targets.get(&vm.id));
        if let Some(target) = restore_target {
            let next_sequence = u32::try_from(
                target
                    .snapshot
                    .node_continuation()
                    .next_plugin_network_output_sequence(),
            )
            .map_err(|_error| {
                loop_factory_error(format!(
                    "restored network TX sequence for `{}` exceeds the plugin ABI",
                    vm.id.name
                ))
            })?;
            launch = launch.with_network_tx_next_sequence(next_sequence);
            if let Some(ninep) = target.snapshot.host_io().ninep() {
                let next_ninep_request_id = ninep.next_plugin_request_id().ok_or_else(|| {
                    loop_factory_error(format!(
                        "restored 9p request id for `{}` exceeds the plugin ABI",
                        vm.id.name
                    ))
                })?;
                launch = launch.with_ninep_next_request_id(next_ninep_request_id);
            }
        }

        launch = self.attach_world_storage_bindings(launch, vm, restored_service_state)?;
        if let Some(initrd) = guest_assets.initrd.as_deref() {
            launch = launch.with_initrd(initrd);
        }
        if self.config.debug.as_ref().is_some_and(|debug| {
            debug.all_nodes
                || debug
                    .node
                    .as_deref()
                    .map_or(index == 0, |selected| selected == vm.id.name)
        }) {
            let backend_path = private_backend_gdbstub_path(node_directory);
            let backend_listen = live_unix_gdbstub_endpoint(&backend_path)?;
            let gdbstub = QemuGdbstubChannelConfig::new(backend_listen)
                .map_err(|error| loop_factory_error(format!("configure QEMU gdbstub: {error}")))?;
            launch = launch.with_gdbstub(gdbstub);
            self.state
                .debug_backend_paths
                .insert(vm.id.clone(), backend_path);
        }

        Ok(launch)
    }

    fn attach_world_storage_bindings(
        &mut self,
        mut launch: QemuLiveNodeStepGateConfig,
        vm: &crucible_engine::model::WorldNode,
        restored_service_state: Option<ProductionNodeServiceState>,
    ) -> Result<QemuLiveNodeStepGateConfig, LifecycleApiError> {
        let block = if let Some(restore) = self.hot_fork_restore.as_mut() {
            restore.block_bindings.remove(&vm.id)
        } else {
            block_binding_for_vm(
                self.source.world(),
                &vm.id,
                self.config.world_artifacts.as_ref(),
            )?
        };
        if let Some(block) = block {
            let queue_binding = crucible_qemu_host::QemuWorldIoBinding::from_world(
                self.source.world(),
                block.queue.node_for_world(self.source.world())?,
            )
            .map_err(|error| loop_factory_error(error.to_string()))?;
            if restored_service_state != Some(ProductionNodeServiceState::PermanentlyFailed) {
                launch = launch.with_world_shmem_block(
                    queue_binding,
                    block.base.clone(),
                    block.durability.clone(),
                );
            }
            self.state.block_bindings.insert(vm.id.clone(), block);
        }

        let ninep = if let Some(restore) = self.hot_fork_restore.as_mut() {
            restore.ninep_bindings.remove(&vm.id)
        } else {
            ninep_binding_for_vm(
                self.source.world(),
                &vm.id,
                self.config.world_artifacts.as_ref(),
            )?
        };
        if let Some(ninep) = ninep {
            let queue_binding = crucible_qemu_host::QemuWorldIoBinding::from_world(
                self.source.world(),
                ninep.queue.node_for_world(self.source.world())?,
            )
            .map_err(|error| loop_factory_error(error.to_string()))?;
            if restored_service_state != Some(ProductionNodeServiceState::PermanentlyFailed) {
                launch =
                    launch.with_world_shmem_ninep(queue_binding, ninep.tree.clone(), ninep.latency);
            }
            self.state.ninep_bindings.insert(vm.id.clone(), ninep);
        }

        Ok(launch)
    }
}

fn apply_fault_capabilities_and_whitebox(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    basis: &PreparedConstructionBasis,
    mut launch: QemuLiveNodeStepGateConfig,
    vm: &crucible_engine::model::WorldNode,
    restored_service_state: Option<ProductionNodeServiceState>,
) -> Result<QemuLiveNodeStepGateConfig, LifecycleApiError> {
    if let Some(capabilities) = source
        .world()
        .fault_topology()
        .node_capabilities
        .iter()
        .find(|capabilities| capabilities.node.as_str() == vm.id.name.as_str())
    {
        if !capabilities.ready_markers.is_empty()
            && vm.white_box != crucible_engine::WhiteBoxPolicy::Enabled
        {
            return Err(loop_factory_error(format!(
                "QEMU node `{}` declares guest ready markers but its authenticated white-box guest event channel is disabled",
                vm.id.name
            )));
        }
        launch = launch.with_fault_capabilities(capabilities.clone());
        if !capabilities.accelerators.is_empty() {
            launch = launch.with_accelerator();
        }
    }

    if vm.white_box != crucible_engine::WhiteBoxPolicy::Enabled {
        return Ok(launch);
    }

    let declarations = source
        .selectables()
        .guest_declarations(&vm.id)
        .map(|declaration| {
            crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanDeclaration::new(
                declaration.name(),
                declaration.domain().canonical_bytes(),
                declaration.default().canonical_bytes(),
                declaration.semantic_tags().iter().cloned().collect(),
                if declaration.required() {
                    crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPresence::Required
                } else {
                    crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPresence::Optional
                },
            )
            .map_err(|error| {
                loop_factory_error(format!(
                    "convert scenario selectable `{}` for `{}`: {error}",
                    declaration.name(),
                    vm.id.name
                ))
            })
        })
        .collect::<Result<Vec<_>, LifecycleApiError>>()?;

    if !declarations.is_empty() {
        let limits = source.selectables().limits();
        let limits = crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanLimits::new(
            limits.declarations_per_node() as usize,
            limits.requests_per_selectable(),
            limits.requests_per_node(),
        )
        .map_err(|error| {
            loop_factory_error(format!(
                "convert scenario selectable limits for `{}`: {error}",
                vm.id.name
            ))
        })?;
        let cold_plan =
            crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan::new(
                limits,
                declarations,
                crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanContinuation::cold(),
            )
            .map_err(|error| {
                loop_factory_error(format!(
                    "build scenario selectable catalog for `{}`: {error}",
                    vm.id.name
                ))
            })?;
        let plan = if let Some(checkpoint) = basis.restore_checkpoint.as_ref()
            && restored_service_state != Some(ProductionNodeServiceState::PermanentlyFailed)
        {
            let restored = checkpoint
                .selectable_catalog_plans
                .get(&vm.id)
                .ok_or_else(|| {
                    loop_factory_error(format!(
                        "exact checkpoint has no selectable catalog continuation for `{}`",
                        vm.id.name
                    ))
                })?;
            if restored.limits() != cold_plan.limits()
                || restored.declarations() != cold_plan.declarations()
                || !selectable_catalog_checkpoint_ready(
                    &checkpoint.configuration,
                    checkpoint.initial_lifecycle_observations_pending,
                    checkpoint.scheduler.event_log_offset().events,
                    restored,
                )
            {
                return Err(loop_factory_error(format!(
                    "exact checkpoint selectable catalog basis differs for `{}`",
                    vm.id.name
                )));
            }
            restored.clone()
        } else {
            cold_plan
        };
        launch = launch.with_selectable_catalog_plan(plan);
    }

    let app_random = if let Some(checkpoint) = &basis.restore_checkpoint {
        production_app_random_checkpoint_config(
            &checkpoint.scheduler,
            scenario,
            checkpoint.branch.as_slice(),
            &vm.id,
        )
        .map_err(|error| {
            loop_factory_error(format!(
                "restore app-random continuation for `{}`: {error}",
                vm.id.name
            ))
        })?
    } else {
        production_app_random_launch_config(scenario, &basis.cold_branches, &vm.id)
    }
    .with_branch_plan(
        config
            .app_random_branch_plans
            .get(&vm.id)
            .cloned()
            .unwrap_or_default(),
    );
    Ok(launch.with_app_random(app_random))
}
