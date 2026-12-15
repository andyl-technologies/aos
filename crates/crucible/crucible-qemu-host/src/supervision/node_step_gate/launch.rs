//! Authoritative live QEMU node bring-up, QMP/plugin setup, and failure reaping.

use super::*;

pub(super) fn build_live_node_with_authority(
    config: &QemuLiveNodeStepGateConfig,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
    identity: QemuLiveNodeIdentity<'_>,
    restore: Option<QemuNodeRestorePlan<'_>>,
    resume_restored: bool,
    exact_binding: Option<crate::spawn::QemuExactDeviceStateBinding>,
) -> Result<QemuNode, QemuLiveNodeStepGateError> {
    let restoring_checkpoint = restore.is_some();
    let run_directory_path = run_directory.path();
    #[cfg(target_os = "linux")]
    let checkpoint_cancellation = retain_checkpoint_operation_cancellation(
        process_contract,
        restore
            .as_ref()
            .map(QemuNodeRestorePlan::exact_checkpoint_cancellation),
    )?;
    if let Some(exact_binding) = exact_binding {
        run_directory
            .require_exact_device_state(exact_binding)
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        if config.resource_requirements().has_root_overlay() {
            run_directory
                .require_exact_root_overlay(exact_binding)
                .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        }
    } else {
        run_directory
            .require_fresh_artifacts()
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
    }
    if run_directory_path != config.run_directory() {
        return Err(QemuLiveNodeStepGateError::PreparedRunDirectoryMismatch {
            configured: config.run_directory().to_path_buf(),
            prepared: run_directory_path.to_path_buf(),
        });
    }
    let debug_guest_activation_listener = (config.whitebox == QemuLaunchPluginSwitch::On)
        .then(|| {
            run_directory
                .bind_child_owned_socket(crate::QEMU_DEBUG_GUEST_ACTIVATION_SOCKET_FILE_NAME)
                .map_err(|source| std::io::Error::other(source.to_string()))
        })
        .transpose()
        .map_err(|source| {
            QemuLiveNodeStepGateError::prime(
                "bind debug guest activation listener",
                QemuNodeChannelError::new(
                    "bind debug guest activation listener",
                    source.to_string(),
                ),
            )
        })?;

    let mut candidate = launch_profile_candidate(config.architecture)
        .with_memory_mib(config.memory_mib)
        .with_smp_vcpus(config.smp_vcpus)
        .with_rr_switch_quantum(config.rr_switch_quantum)
        .with_scenario_seed(config.scenario_seed);
    if let Some(cmdline) = &config.kernel_cmdline {
        candidate = candidate.with_kernel_cmdline(cmdline.clone());
    }
    let profile = candidate
        .try_into_deterministic()
        .map_err(|source| QemuLiveNodeStepGateError::LaunchProfile { source })?;
    profile
        .guest_entropy_seed_file()
        .write_to_dir(run_directory_path)
        .map_err(|source| QemuLiveNodeStepGateError::GuestEntropySeed {
            path: run_directory_path.to_path_buf(),
            source,
        })?;

    let qmp_config = QemuQmpChannelConfig::new(GATE_QMP_SOCKET_FILE_NAME)
        .map_err(|source| QemuLiveNodeStepGateError::QmpChannelConfig { source })?;
    let vm = vm_launch_config(config, identity.node);
    let plugin = live_node_plugin_config(
        config,
        &profile,
        &vm,
        identity.node,
        Some((run_directory, process_contract)),
    )?;
    let mut command = match (
        &config.fault_capabilities,
        &config.exact_gate_fault_manifests,
    ) {
        (Some(capabilities), None) => {
            let requirement = crate::QemuFaultCapabilityRequirement::current_v1_for_node(
                capabilities,
            )
            .map_err(|_source| QemuLiveNodeStepGateError::LaunchCommand {
                source: QemuLaunchCommandError::InvalidFaultCapabilityRequirement,
            })?;
            QemuLaunchCommandBuilder::new(
                profile,
                vm,
                path_text(&config.qemu_executable),
                plugin,
                requirement,
            )
        }
        (None, Some(manifests)) => {
            let requirement = crate::QemuFaultCapabilityRequirement::exact_live_gate_v1(
                config.architecture,
                profile.cpu_model().to_owned(),
                identity.node,
                manifests,
            )
            .map_err(|_source| QemuLiveNodeStepGateError::LaunchCommand {
                source: QemuLaunchCommandError::InvalidFaultCapabilityRequirement,
            })?;
            QemuLaunchCommandBuilder::new_for_exact_live_gate(
                profile,
                vm,
                path_text(&config.qemu_executable),
                plugin,
                requirement,
            )
            .map_err(|source| QemuLiveNodeStepGateError::LaunchCommand { source })?
        }
        (None, None) => QemuLaunchCommandBuilder::new_for_live_gate(
            profile,
            vm,
            path_text(&config.qemu_executable),
            plugin,
            config.architecture,
        ),
        (Some(_), Some(_)) => {
            return Err(QemuLiveNodeStepGateError::ExactSnapshotInvariant {
                reason: String::from(
                    "World and gate-replay capability manifests were both configured",
                ),
            });
        }
    }
    .with_qmp(qmp_config.clone());
    if config.whitebox == QemuLaunchPluginSwitch::On {
        command = command.with_debug_guest_activation_endpoint();
    }
    if let Some(gdbstub) = &config.gdbstub {
        command = command.with_gdbstub(gdbstub.clone());
    }
    if config.console_capture {
        command = command.with_console_capture();
    }
    if config.guest_derived_code_buffer {
        command = command.with_guest_derived_code_buffer();
    }
    command = config.apply_diagnostic_trace(command);
    let command = command
        .build()
        .map_err(|source| QemuLiveNodeStepGateError::LaunchCommand { source })?;
    if config.rr_control_boundary_trace {
        run_directory
            .prepare_rr_control_boundary_trace()
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
    } else if config.runtime_determinism_trace || config.runtime_liveness_trace {
        run_directory
            .prepare_runtime_determinism_trace()
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
    }

    let region_config = RegionConfig::new(1, config.queue_capacity);
    let allocation = RegionAllocation::new(region_config)
        .map_err(|source| QemuLiveNodeStepGateError::RegionLayout { source })?;
    let spawned = spawn_prepared_qemu_child_with_fds_in_directory_guarded(
        &command,
        run_directory,
        allocation.layout().region_size,
        process_contract,
    )
    .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
    let (child, resources) = spawned.into_parts();

    let (child, setup) = complete_host_setup_or_reap(child, || {
        complete_qemu_host_plugin_setup_with_plugin_setup_plan(
            resources.into_setup_resources(),
            region_config,
            GATE_SLOT,
            command.fault_capability_requirement(),
            command.plugin_setup_plan(),
        )
    })?;

    macro_rules! launch_try {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(primary) => return Err(reap_failed_live_node_child(child, primary)),
            }
        };
    }

    let debug_guest_activation_stream = launch_try!(
        debug_guest_activation_listener
            .map(|listener| listener.accept_from(child.process_id()))
            .transpose()
            .map_err(|source| {
                QemuLiveNodeStepGateError::prime(
                    "accept debug guest activation stream",
                    QemuNodeChannelError::new(
                        "accept debug guest activation stream",
                        source.to_string(),
                    ),
                )
            })
    );
    let console_observation = launch_try!(
        config
            .console_capture
            .then(|| {
                // QEMU realizes chardevs before the plugin publishes its setup ACK,
                // so a missing socket here is a launch failure rather than a race.
                crate::unix_socket_path::connect(
                    &run_directory_path.join(crate::QEMU_CONSOLE_SOCKET_FILE_NAME),
                )
            })
            .transpose()
            .map_err(|source| {
                QemuLiveNodeStepGateError::prime(
                    "connect console observation",
                    QemuNodeChannelError::new("connect QEMU console stream", source.to_string()),
                )
            })
    );

    let console_spool = console_observation
        .as_ref()
        .map(|_stream| QemuConsoleObservationSpool::new());
    let runtime = launch_try!(
        QemuLiveHostIoRuntime::from_shmem_fd(
            setup.shmem_as_fd(),
            setup.wake_as_fd(),
            setup.region().region_len,
            GATE_SLOT,
        )
        .map(|runtime| runtime.with_clamp_timeout(config.completion_timeout))
        .map_err(|source| QemuLiveNodeStepGateError::HostIoRuntime { source })
    );
    let mut runtime = match (console_observation, console_spool.as_ref()) {
        (Some(output), Some(spool)) => {
            let reader = launch_try!(
                QemuConsoleObservationReader::new(output, spool.clone()).map_err(|source| {
                    QemuLiveNodeStepGateError::prime(
                        "configure console observation",
                        QemuNodeChannelError::new(
                            "configure QEMU console stream",
                            source.to_string(),
                        ),
                    )
                })
            );
            launch_try!(
                runtime
                    .with_console_observation(reader)
                    .map_err(|source| QemuLiveNodeStepGateError::HostIoRuntime { source })
            )
        }
        (None, None) => runtime,
        _ => {
            return Err(reap_failed_live_node_child(
                child,
                QemuLiveNodeStepGateError::prime(
                    "configure console observation",
                    QemuNodeChannelError::new(
                        "configure QEMU console stream",
                        "console stream and staging spool disagreed",
                    ),
                ),
            ));
        }
    };
    let mut block_servicer = if let Some(block) = &config.shmem_block {
        let mut servicer = launch_try!(
            match &block.world_binding {
                Some(binding) =>
                    QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency_and_binding(
                        setup.shmem_as_fd(),
                        setup.region().region_len,
                        GATE_SLOT,
                        block.base.clone(),
                        BlockLatency::default(),
                        binding.clone(),
                    ),
                None => QemuLiveBlockIoServicer::from_shmem_fd_with_base(
                    setup.shmem_as_fd(),
                    setup.region().region_len,
                    GATE_SLOT,
                    block.base.clone(),
                ),
            }
            .map_err(|source| QemuLiveNodeStepGateError::BlockServicer { source })
        );
        launch_try!(
            servicer
                .configure_storage_faults(block.durability.clone(), block.require_fault_directives)
                .map_err(|source| QemuLiveNodeStepGateError::BlockServicer { source })
        );
        Some(servicer)
    } else {
        None
    };
    let mut ninep_servicer = launch_try!(
        config
            .shmem_ninep
            .as_ref()
            .map(|ninep| {
                match &ninep.world_binding {
                    Some(binding) => QemuLive9pIoServicer::from_shmem_fd_with_tree_and_binding(
                        setup.shmem_as_fd(),
                        setup.region().region_len,
                        GATE_SLOT,
                        ninep.tree.clone(),
                        ninep.latency,
                        binding.clone(),
                    ),
                    None => QemuLive9pIoServicer::from_shmem_fd_with_tree(
                        setup.shmem_as_fd(),
                        setup.region().region_len,
                        GATE_SLOT,
                        ninep.tree.clone(),
                        ninep.latency,
                    ),
                }
            })
            .transpose()
            .map_err(|source| QemuLiveNodeStepGateError::NinepServicer { source })
    );
    let accelerator_servicer = launch_try!(
        config
            .accelerator
            .then(|| {
                QemuLiveAcceleratorServicer::from_shmem_fd(
                    setup.shmem_as_fd(),
                    setup.region().region_len,
                    GATE_SLOT,
                )
            })
            .transpose()
            .map_err(|source| QemuLiveNodeStepGateError::AcceleratorServicer { source })
    );
    let boot_backpressure_payload = (!restoring_checkpoint)
        .then_some(config.boot_network_backpressure_capture.as_ref())
        .flatten()
        .map(|capture| capture.payload.as_slice());
    let prepared_priming = launch_try!(prepare_guest_prime(
        &setup,
        identity,
        config.coverage,
        boot_backpressure_payload,
    ));
    let mut qmp = launch_try!(
        crate::QemuQmpVmStateControlChannel::connect_unix_socket_with_policies(
            qmp_config.socket_path(run_directory_path),
            crate::QmpJobPollPolicy::default(),
            crate::QmpIoTimeoutPolicy::from_command_timeout(config.completion_timeout),
        )
        .map_err(|source| QemuLiveNodeStepGateError::QmpConnect { source })
    );
    if command.resource_requirements().has_root_overlay() {
        // Sealing must reopen the admitted root read-only through its original
        // RO/RW fdset pair. The same channel retires that pair after sealing.
        qmp.retain_guarded_launch_fdsets_until_disk_seal();
    } else {
        launch_try!(
            qmp.adopt_guarded_launch_fdsets(false)
                .map_err(|source| QemuLiveNodeStepGateError::QmpLaunchFdsetAdoption { source })
        );
    }
    let realized_projection_manifest = launch_try!(
        qmp.query_fingerprint_projection_manifest()
            .map_err(|source| QemuLiveNodeStepGateError::FingerprintProjectionManifest { source })
    );
    let expected_projection_manifest = command.fingerprint_projection_manifest();
    if &realized_projection_manifest != expected_projection_manifest {
        return Err(reap_failed_live_node_child(
            child,
            QemuLiveNodeStepGateError::FingerprintProjectionManifest {
                source: QemuNodeChannelError::new(
                    "authenticate realized fingerprint projection manifest",
                    format!(
                        "expected schema/count/digest {}/{}/{}, observed {}/{}/{}; first difference: {}",
                        expected_projection_manifest.schema_version,
                        expected_projection_manifest.sections,
                        expected_projection_manifest.digest,
                        realized_projection_manifest.schema_version,
                        realized_projection_manifest.sections,
                        realized_projection_manifest.digest,
                        expected_projection_manifest
                            .first_difference(&realized_projection_manifest),
                    ),
                ),
            },
        ));
    }
    launch_try!(
        qmp.resume_guest_acknowledged()
            .map_err(|source| QemuLiveNodeStepGateError::QmpStart { source })
    );
    let mut priming = launch_try!(complete_guest_prime(
        &setup,
        config.completion_timeout,
        prepared_priming,
        block_servicer.as_mut(),
        ninep_servicer.as_mut(),
        boot_backpressure_payload,
    ));
    if !restoring_checkpoint
        && let Some(capture) = config.boot_network_backpressure_capture.as_ref()
        && capture.capture_icount > 1
    {
        let initial_network = launch_try!(priming.retained_network.take().ok_or_else(|| {
            QemuLiveNodeStepGateError::ExactSnapshotInvariant {
                reason: String::from(
                    "boot backpressure continuation lost its icount-1 transport state",
                ),
            }
        }));
        priming = launch_try!(continue_boot_network_backpressure_capture(
            &setup,
            config.completion_timeout,
            identity,
            config.coverage,
            BootNetworkBackpressureContinuation {
                block: block_servicer.as_mut(),
                ninep: ninep_servicer.as_mut(),
                payload: capture.payload.as_slice(),
                capture_icount: capture.capture_icount,
                initial_network,
                emitted_frames: priming.emitted_frames,
                observable_events: priming.observable_events,
            },
        ));
    }
    runtime = launch_try!(finish_guest_prime_runtime(
        runtime,
        block_servicer,
        ninep_servicer,
        accelerator_servicer,
        config.shmem_block.as_ref().map(|block| block.latency),
        config.completion_timeout,
    ));
    let qmp = if config.whitebox == QemuLaunchPluginSwitch::On {
        let activation_stream = launch_try!(debug_guest_activation_stream.ok_or_else(|| {
            QemuLiveNodeStepGateError::prime(
                "configure debug guest activation stream",
                QemuNodeChannelError::new(
                    "configure debug guest activation stream",
                    "white-box launch omitted its activation stream",
                ),
            )
        }));
        qmp.with_predeclared_debug_guest_endpoint()
            .with_debug_guest_activation_stream(activation_stream)
    } else {
        qmp
    };

    let shmem_config = QemuQuantumShmemConfig::new(node_id(identity.node), GATE_SLOT)
        .with_router(node_id(identity.router), SLOT_NET_ROUTER as u32)
        .with_coverage(basic_block_coverage_config(config.coverage));
    let factory_runtime = QemuNodeFactoryRuntime::new(
        shmem_config,
        GateSendAuthorizer,
        gate_shutdown_policy(),
        gate_async_policy(
            config.completion_timeout,
            config.unbounded_advance_completion,
        ),
        QemuCrashDetector::new(identity.crash_detector),
        runtime,
    );
    let mut node = match restore {
        Some(restore) if resume_restored => {
            build_qemu_node_from_restored_checkpoint(child, setup, qmp, restore, factory_runtime)
        }
        Some(restore) => build_qemu_node_from_restored_checkpoint_paused(
            child,
            setup,
            qmp,
            restore,
            factory_runtime,
        ),
        None => build_qemu_node_from_completed_setup(child, setup, qmp, factory_runtime),
    }
    .map_err(|source| QemuLiveNodeStepGateError::NodeFactory { source })?;

    macro_rules! node_try {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(primary) => return Err(reap_failed_live_node(node, primary)),
            }
        };
    }

    if let Some(gdbstub) = &config.gdbstub {
        node = node.with_gdbstub(gdbstub.clone());
    }
    node = node.with_rr_switch_quantum(config.rr_switch_quantum);
    if let Some(console_spool) = console_spool {
        node = node.with_console_observation(node_id(identity.node), console_spool);
    }
    if !restoring_checkpoint {
        node_try!(
            node.retain_priming_network_outputs(priming.emitted_frames)
                .map_err(|source| {
                    QemuLiveNodeStepGateError::node_op("retain priming network outputs", source)
                })
        );
    }
    #[cfg(target_os = "linux")]
    node.install_checkpoint_cancellation(checkpoint_cancellation);
    if let Some(network) = &priming.retained_network {
        node_try!(
            node.restore_network_transport_for_gate(network)
                .map_err(|source| {
                    QemuLiveNodeStepGateError::node_op(
                        "bind retained priming network continuation",
                        source,
                    )
                })
        );
    }
    let ready_boundary = node_try!(node.synchronize_observed_time().map_err(|source| {
        QemuLiveNodeStepGateError::node_op("synchronize primed icount", source)
    }));
    if !restoring_checkpoint {
        node = node.with_priming_observable_events(priming.observable_events, ready_boundary);
    }
    Ok(node)
}

#[cfg(target_os = "linux")]
pub(super) fn retain_checkpoint_operation_cancellation(
    process_contract: &QemuChildProcessContract,
    exact_restore_cancellation: Option<BorrowedFd<'_>>,
) -> Result<std::os::fd::OwnedFd, QemuLiveNodeStepGateError> {
    let retained = process_contract
        .try_clone_cancellation_event()
        .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
    if let Some(restore) = exact_restore_cancellation {
        require_same_checkpoint_cancellation(retained.as_fd(), restore)?;
    }
    Ok(retained)
}

#[cfg(target_os = "linux")]
pub(super) fn require_same_checkpoint_cancellation(
    retained: BorrowedFd<'_>,
    restore: BorrowedFd<'_>,
) -> Result<(), QemuLiveNodeStepGateError> {
    use std::os::fd::AsRawFd as _;

    let retained_identity = crate::node::eventfd_id(retained.as_raw_fd())
        .map_err(|source| QemuLiveNodeStepGateError::CheckpointCancellation { source })?;
    let restore_identity = crate::node::eventfd_id(restore.as_raw_fd())
        .map_err(|source| QemuLiveNodeStepGateError::CheckpointCancellation { source })?;
    if retained_identity != restore_identity {
        return Err(QemuLiveNodeStepGateError::CheckpointCancellation {
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "exact restore cancellation differs from the process contract",
            ),
        });
    }
    Ok(())
}

pub(super) fn reap_failed_live_node_child(
    mut child: crate::QemuNodeChild,
    primary: QemuLiveNodeStepGateError,
) -> QemuLiveNodeStepGateError {
    match child.force_kill_and_reap_failed_realization() {
        Ok(()) => primary,
        Err(cleanup) => QemuLiveNodeStepGateError::FailedCleanup {
            primary: Box::new(primary),
            cleanup,
            unreaped_child: Some(Box::new(child)),
        },
    }
}

pub(super) fn reap_failed_host_setup_child(
    child: crate::QemuNodeChild,
    source: QemuHostPluginSetupError,
) -> QemuLiveNodeStepGateError {
    reap_failed_live_node_child(child, QemuLiveNodeStepGateError::HostSetup { source })
}

pub(super) fn complete_host_setup_or_reap<T>(
    child: crate::QemuNodeChild,
    complete: impl FnOnce() -> Result<T, QemuHostPluginSetupError>,
) -> Result<(crate::QemuNodeChild, T), QemuLiveNodeStepGateError> {
    match complete() {
        Ok(setup) => Ok((child, setup)),
        Err(source) => Err(reap_failed_host_setup_child(child, source)),
    }
}

pub(super) fn reap_failed_live_node(
    mut node: QemuNode,
    primary: QemuLiveNodeStepGateError,
) -> QemuLiveNodeStepGateError {
    match node.reap_failed_realization() {
        Ok(()) => primary,
        Err(cleanup) => QemuLiveNodeStepGateError::FailedCleanup {
            primary: Box::new(primary),
            cleanup,
            unreaped_child: node.into_direct_child_for_quarantine().map(Box::new),
        },
    }
}
