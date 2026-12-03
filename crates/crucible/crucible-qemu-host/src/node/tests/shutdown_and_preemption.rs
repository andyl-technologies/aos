//! QEMU-node preemption, debugger, failure, and shutdown behavior.

use super::*;

#[cfg(target_os = "linux")]
#[test]
fn orphan_quarantine_ignores_a_reused_process_identity() -> Result<(), Box<dyn Error>> {
    let current = linux_process_identity(std::process::id())?
        .ok_or("test process should have a Linux process identity")?;
    let mismatched = QemuProcessIdentity {
        start_time_ticks: current
            .start_time_ticks
            .checked_add(1)
            .ok_or("test start-time tick should increment")?,
        ..current
    };

    quarantine_orphaned_qemu_process(&mismatched, Duration::from_millis(10))?;
    assert!(linux_process_identity(std::process::id())?.is_some());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn process_identity_components_reuse_preowned_executable_storage() -> Result<(), Box<dyn Error>> {
    let current = linux_process_identity(std::process::id())?
        .ok_or("test process should have a Linux process identity")?;
    let (process_id, start_time_ticks) =
        super::super::linux_process_identity_components(std::process::id(), &current.executable)?;

    assert_eq!(process_id, current.process_id);
    assert_eq!(start_time_ticks, current.start_time_ticks);
    Ok(())
}

#[test]
fn qemu_node_publishes_scheduler_preemption_before_owned_run() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_runtime(
        Arc::clone(&log),
        false,
        false,
        false,
        [
            QemuAsyncWaitOutcome::Completed,
            QemuAsyncWaitOutcome::Completed,
        ],
    )?;

    let decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant { ticks: 27 },
        kind: crucible_engine::PreemptionKind::InterruptAt {
            target_vcpu: crucible_engine::VcpuId { index: 1 },
            irq: crucible_engine::IrqVector { vector: 48 },
        },
    };
    SimulationBackend::step_to(&mut node, VirtualTime { ticks: 23 })?;
    SimulationBackend::apply(
        &mut node,
        &BackendEffect::Preemption(decision.clone()),
        VirtualTime { ticks: 23 },
    )?;
    let observation = SimulationBackend::step_to(&mut node, VirtualTime { ticks: 29 })?;
    assert_eq!(observation.applied_preemptions, vec![decision]);

    let calls = recorded(&log);
    let command_index = calls
        .iter()
        .position(|call| matches!(call, ChannelCall::ShmemPreemption(_)))
        .ok_or("preemption command was not published")?;
    let second_run_index = calls
        .iter()
        .rposition(|call| matches!(call, ChannelCall::ShmemStart(29)))
        .ok_or("second RUN was not started")?;
    assert!(command_index < second_run_index);
    assert_eq!(
        calls[command_index],
        ChannelCall::ShmemPreemption(SchedulerPreemptionCommand {
            at_tick: 27,
            deadline_tick: 23,
            ceiling_tick: 29,
            kind: ShmemSchedulerPreemptionKind::InterruptAt {
                target_vcpu: 1,
                irq: 48,
            },
        })
    );

    SimulationBackend::shutdown(&mut node)?;
    Ok(())
}

#[test]
fn qemu_node_keeps_exact_preemption_after_an_idle_time_jump() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_runtime(
        Arc::clone(&log),
        false,
        false,
        false,
        [QemuAsyncWaitOutcome::Completed],
    )?;

    // The VM can advance logical time without retiring any instruction.
    node.last_observed_time = VirtualTime { ticks: 1_000 };
    let decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant { ticks: 1_001 },
        kind: crucible_engine::PreemptionKind::InterruptAt {
            target_vcpu: crucible_engine::VcpuId { index: 1 },
            irq: crucible_engine::IrqVector { vector: 48 },
        },
    };
    SimulationBackend::apply(
        &mut node,
        &BackendEffect::Preemption(decision.clone()),
        VirtualTime { ticks: 1_000 },
    )?;
    let observation = SimulationBackend::step_to(&mut node, VirtualTime { ticks: 1_050 })?;
    assert_eq!(observation.applied_preemptions, vec![decision]);

    assert!(
        recorded(&log).contains(&ChannelCall::ShmemPreemption(SchedulerPreemptionCommand {
            at_tick: 1_001,
            deadline_tick: 1_000,
            ceiling_tick: 1_050,
            kind: ShmemSchedulerPreemptionKind::InterruptAt {
                target_vcpu: 1,
                irq: 48,
            },
        }))
    );
    SimulationBackend::shutdown(&mut node)?;
    Ok(())
}

#[test]
fn qemu_node_reports_applied_vcpu_switch_preemption_from_consumed_sequence()
-> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_runtime(
        Arc::clone(&log),
        false,
        false,
        false,
        [
            QemuAsyncWaitOutcome::Completed,
            QemuAsyncWaitOutcome::Completed,
        ],
    )?;

    let decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant { ticks: 18 },
        kind: crucible_engine::PreemptionKind::VcpuSwitch {
            from_vcpu: crucible_engine::VcpuId { index: 0 },
            to_vcpu: crucible_engine::VcpuId { index: 1 },
        },
    };
    SimulationBackend::step_to(&mut node, VirtualTime { ticks: 10 })?;
    SimulationBackend::apply(
        &mut node,
        &BackendEffect::Preemption(decision.clone()),
        VirtualTime { ticks: 10 },
    )?;
    let observation = SimulationBackend::step_to(&mut node, VirtualTime { ticks: 25 })?;

    assert_eq!(observation.applied_preemptions, vec![decision]);
    assert!(
        recorded(&log).contains(&ChannelCall::ShmemPreemption(SchedulerPreemptionCommand {
            at_tick: 18,
            deadline_tick: 10,
            ceiling_tick: 25,
            kind: ShmemSchedulerPreemptionKind::VcpuSwitch {
                from_vcpu: 0,
                to_vcpu: 1,
            },
        }))
    );

    SimulationBackend::shutdown(&mut node)?;
    Ok(())
}

#[test]
fn qemu_node_does_not_report_unconsumed_scheduler_preemption() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            leave_preemptions_unconsumed: true,
            ..ScriptedNodeOptions::default()
        },
        [QemuAsyncWaitOutcome::Completed],
    )?;

    let decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant { ticks: 12 },
        kind: crucible_engine::PreemptionKind::InterruptAt {
            target_vcpu: crucible_engine::VcpuId { index: 0 },
            irq: crucible_engine::IrqVector { vector: 33 },
        },
    };
    SimulationBackend::apply(
        &mut node,
        &BackendEffect::Preemption(decision),
        VirtualTime { ticks: 0 },
    )?;
    let observation = SimulationBackend::step_to(&mut node, VirtualTime { ticks: 20 })?;

    assert!(observation.applied_preemptions.is_empty());
    SimulationBackend::shutdown(&mut node)?;
    Ok(())
}

#[test]
fn qemu_node_set_tracks_preemption_acknowledgement_across_inbound_capped_reissues()
-> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            network_output: Some(ScriptedNetworkOutput {
                emit_tick: 0,
                stopped_tick: 15,
                outcome: AdvanceOutcome::Paused {
                    at: Icount { retired: 15 },
                },
                next_deadline: None,
                frames: 0,
            }),
            cap_quanta_at_staged_inbound: true,
            ..ScriptedNodeOptions::default()
        },
        [
            QemuAsyncWaitOutcome::Completed,
            QemuAsyncWaitOutcome::Completed,
        ],
    )?;
    let vm_a = node_id("vm-a");
    let mut nodes = QemuNodeSet::new();
    nodes.insert(vm_a.clone(), node);

    // Stage an inbound frame at tick 15 so the first quantum is capped at 15,
    // deferring plugin acknowledgement of the ceiling-29 preemption until reissue.
    SimulationBackend::apply(
        &mut nodes,
        &BackendEffect::DeliverInput(BackendInput {
            node: vm_a.clone(),
            payload: vec![1, 2, 3],
        }),
        VirtualTime { ticks: 15 },
    )?;
    let decision = crucible_engine::PreemptionDecision {
        node: vm_a.clone(),
        at: crucible_engine::SimInstant { ticks: 27 },
        kind: crucible_engine::PreemptionKind::VcpuSwitch {
            from_vcpu: crucible_engine::VcpuId { index: 0 },
            to_vcpu: crucible_engine::VcpuId { index: 1 },
        },
    };

    let observation = nodes.step_node_to_with_preemptions(
        &vm_a,
        VirtualTime { ticks: 29 },
        std::slice::from_ref(&decision),
    )?;

    assert_eq!(observation.reached, VirtualTime { ticks: 29 });
    assert_eq!(observation.applied_preemptions, vec![decision]);
    let published_count = recorded(&log)
        .iter()
        .filter(|call| matches!(call, ChannelCall::ShmemPreemption(_)))
        .count();
    assert_eq!(published_count, 1);

    SimulationBackend::shutdown(&mut nodes)?;
    Ok(())
}

fn two_node_concurrent_admissions()
-> Result<Vec<crucible_engine::PreparedRunAdmission>, Box<dyn Error>> {
    let nodes = ["vm-a", "vm-b"]
        .into_iter()
        .map(|name| {
            crucible_engine::WorldNodeDef::Vm(crucible_engine::WorldNode {
                id: node_id(name),
                arch: crucible_engine::VmArchitecture::X86_64,
                memory_mib: crucible_engine::NodeTemplate::DEFAULT_MEMORY_MIB,
                cmdline: String::new(),
                ready_point: crucible_engine::ReadyPoint::FixedIcount {
                    icount: Icount { retired: 0 },
                },
                white_box: crucible_engine::WhiteBoxPolicy::Disabled,
                smp_vcpus: 2,
                kernel: None,
                root_image: None,
                initrd: None,
            })
        })
        .collect::<Vec<_>>();
    let world = crucible_engine::model::World::from_node_defs_and_links(nodes, Vec::new())?;
    let runtime = crucible_engine::SchedulerLivenessScenario::from_runnable_world(
        "concurrent-preemption-fixture",
        4,
        crucible_engine::SimInstant { ticks: 40 },
        0,
        &world,
    );
    let scheduler = crucible_engine::SingleScheduler::from_world(
        runtime,
        &world,
        &crucible_engine::model::MemoryDagStore::new(),
        crucible_engine::WorldIoLayoutPolicy::default(),
    )?;
    Ok(scheduler.prepare_run_admissions_for_test(2)?)
}

#[test]
fn qemu_node_set_concurrent_runs_publish_and_report_vcpu_switch_and_interrupt_preemptions()
-> Result<(), Box<dyn Error>> {
    use crucible_engine::{
        ConcurrentBackendRun, ConcurrentBackendRunResult, ConcurrentSimulationBackend,
    };

    let admissions = two_node_concurrent_admissions()?;
    let admission_a = admissions
        .iter()
        .find(|admission| admission.node() == &node_id("vm-a"))
        .cloned()
        .ok_or("missing vm-a admission")?;
    let admission_b = admissions
        .iter()
        .find(|admission| admission.node() == &node_id("vm-b"))
        .cloned()
        .ok_or("missing vm-b admission")?;
    let ceiling_a = admission_a.dispatch_horizon().icount.retired;
    let ceiling_b = admission_b.dispatch_horizon().icount.retired;

    let log_a = shared_log();
    let log_b = shared_log();
    let mut nodes = QemuNodeSet::new();
    nodes.insert(
        node_id("vm-a"),
        scripted_node_with_options(
            Arc::clone(&log_a),
            ScriptedNodeOptions {
                network_output: Some(ScriptedNetworkOutput {
                    emit_tick: 0,
                    stopped_tick: ceiling_a,
                    outcome: AdvanceOutcome::ReachedHorizon,
                    next_deadline: None,
                    frames: 0,
                }),
                ..ScriptedNodeOptions::default()
            },
            [QemuAsyncWaitOutcome::Completed],
        )?,
    );
    nodes.insert(
        node_id("vm-b"),
        scripted_node_with_options(
            Arc::clone(&log_b),
            ScriptedNodeOptions {
                network_output: Some(ScriptedNetworkOutput {
                    emit_tick: 0,
                    stopped_tick: ceiling_b,
                    outcome: AdvanceOutcome::ReachedHorizon,
                    next_deadline: None,
                    frames: 0,
                }),
                ..ScriptedNodeOptions::default()
            },
            [QemuAsyncWaitOutcome::Completed],
        )?,
    );

    let switch_decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant {
            ticks: ceiling_a / 2,
        },
        kind: crucible_engine::PreemptionKind::VcpuSwitch {
            from_vcpu: crucible_engine::VcpuId { index: 0 },
            to_vcpu: crucible_engine::VcpuId { index: 1 },
        },
    };
    let irq_decision = crucible_engine::PreemptionDecision {
        node: node_id("vm-b"),
        at: crucible_engine::SimInstant {
            ticks: ceiling_b / 2,
        },
        kind: crucible_engine::PreemptionKind::InterruptAt {
            target_vcpu: crucible_engine::VcpuId { index: 1 },
            irq: crucible_engine::IrqVector { vector: 52 },
        },
    };

    let results = nodes.execute_concurrent_runs(
        vec![
            ConcurrentBackendRun {
                admission: admission_a,
                preemptions: vec![switch_decision.clone()],
            },
            ConcurrentBackendRun {
                admission: admission_b,
                preemptions: vec![irq_decision.clone()],
            },
        ],
        2,
    )?;

    assert_eq!(results.len(), 2);
    let ConcurrentBackendRunResult::Completed(outcome_a) = &results[0] else {
        panic!("expected completed outcome for vm-a, got {:?}", results[0]);
    };
    let ConcurrentBackendRunResult::Completed(outcome_b) = &results[1] else {
        panic!("expected completed outcome for vm-b, got {:?}", results[1]);
    };
    assert_eq!(outcome_a.node, node_id("vm-a"));
    assert_eq!(outcome_a.step.applied_preemptions, vec![switch_decision]);
    assert_eq!(outcome_b.node, node_id("vm-b"));
    assert_eq!(outcome_b.step.applied_preemptions, vec![irq_decision]);

    assert!(
        recorded(&log_a).contains(&ChannelCall::ShmemPreemption(SchedulerPreemptionCommand {
            at_tick: ceiling_a / 2,
            deadline_tick: 0,
            ceiling_tick: ceiling_a,
            kind: ShmemSchedulerPreemptionKind::VcpuSwitch {
                from_vcpu: 0,
                to_vcpu: 1,
            },
        }))
    );
    assert!(
        recorded(&log_b).contains(&ChannelCall::ShmemPreemption(SchedulerPreemptionCommand {
            at_tick: ceiling_b / 2,
            deadline_tick: 0,
            ceiling_tick: ceiling_b,
            kind: ShmemSchedulerPreemptionKind::InterruptAt {
                target_vcpu: 1,
                irq: 52,
            },
        }))
    );

    SimulationBackend::shutdown(&mut nodes)?;
    Ok(())
}

#[test]
fn qemu_node_set_concurrent_runs_reject_invalid_preemptions_before_dispatch()
-> Result<(), Box<dyn Error>> {
    use crucible_engine::{ConcurrentBackendRun, ConcurrentSimulationBackend};

    let log_a = shared_log();
    let mut nodes = QemuNodeSet::new();
    nodes.insert(
        node_id("vm-a"),
        scripted_node_with_runtime(
            Arc::clone(&log_a),
            false,
            false,
            false,
            [QemuAsyncWaitOutcome::Completed],
        )?,
    );

    let admission_a = two_node_concurrent_admissions()?
        .into_iter()
        .find(|admission| admission.node() == &node_id("vm-a"))
        .ok_or("missing vm-a admission")?;

    let foreign = crucible_engine::PreemptionDecision {
        node: node_id("vm-b"),
        at: crucible_engine::SimInstant { ticks: 1 },
        kind: crucible_engine::PreemptionKind::VcpuSwitch {
            from_vcpu: crucible_engine::VcpuId { index: 0 },
            to_vcpu: crucible_engine::VcpuId { index: 1 },
        },
    };
    assert!(matches!(
        nodes.execute_concurrent_runs(
            vec![ConcurrentBackendRun {
                admission: admission_a.clone(),
                preemptions: vec![foreign],
            }],
            1,
        ),
        Err(BackendError::Rejected { message }) if message.contains("received preemption for `vm-b`")
    ));

    let valid = crucible_engine::PreemptionDecision {
        node: node_id("vm-a"),
        at: crucible_engine::SimInstant { ticks: 1 },
        kind: crucible_engine::PreemptionKind::InterruptAt {
            target_vcpu: crucible_engine::VcpuId { index: 0 },
            irq: crucible_engine::IrqVector { vector: 40 },
        },
    };
    assert!(matches!(
        nodes.execute_concurrent_runs(
            vec![ConcurrentBackendRun {
                admission: admission_a,
                preemptions: vec![valid.clone(), valid],
            }],
            1,
        ),
        Err(BackendError::Rejected { message }) if message.contains("at most one scheduler preemption")
    ));
    assert!(recorded(&log_a).is_empty());

    SimulationBackend::shutdown(&mut nodes)?;
    Ok(())
}

#[test]
fn qemu_node_reports_shmem_failures_as_backend_rejections() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node(Arc::clone(&log), false, true, false)?;

    let result = Backend::advance_to_horizon(
        &mut node,
        ExecutionHorizon {
            icount: Icount { retired: 99 },
        },
    );

    assert_eq!(
        result,
        Err(BackendError::Rejected {
            message: String::from(
                "bounded QEMU async driver failed: QEMU async shared-memory channel failed: advance_to_horizon failed: futex wake failed"
            ),
        })
    );
    assert_eq!(
        recorded(&log),
        vec![ChannelCall::HostYield, ChannelCall::ShmemStart(99)]
    );
    assert!(node.shutdown_child()?.reaped);

    Ok(())
}

#[test]
fn qemu_node_timeout_reports_crash_and_runs_shutdown() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_runtime(
        Arc::clone(&log),
        false,
        false,
        false,
        [QemuAsyncWaitOutcome::TimedOut],
    )?;

    let result = Backend::advance_to_horizon(
        &mut node,
        ExecutionHorizon {
            icount: Icount { retired: 31 },
        },
    );

    match result {
        Err(BackendError::Rejected { message }) => {
            assert!(message.contains("QEMU node crashed during bounded await"));
            assert!(message.contains("BoundedAwaitTimeout"));
        }
        other => panic!("expected bounded timeout crash, got {other:?}"),
    }
    assert!(node.child_reaped());
    assert_eq!(
        node.lifecycle_state(),
        QemuNodeLifecycleState::ShutdownRequested
    );
    assert_eq!(
        recorded(&log),
        vec![
            ChannelCall::HostYield,
            ChannelCall::ShmemStart(31),
            ChannelCall::HostAwait {
                wait: QemuAsyncWait::AdvanceCompletion,
                timeout: Duration::from_millis(4),
                outcome: QemuAsyncWaitOutcome::TimedOut,
            },
            ChannelCall::PluginQuit,
            ChannelCall::QmpQuit,
        ]
    );

    Ok(())
}

#[test]
fn qemu_node_terminates_after_indeterminate_qmp_save_failure() -> Result<(), Box<dyn Error>> {
    assert_native_capture_failure_reaps(
        ScriptedNodeOptions {
            fail_qmp_snapshot: true,
            ..ScriptedNodeOptions::default()
        },
        "QMP error",
    )
}

#[test]
fn qemu_node_qmp_timeout_terminates_indeterminate_save_job() -> Result<(), Box<dyn Error>> {
    assert_native_capture_failure_reaps(
        ScriptedNodeOptions {
            qmp_snapshot_timeout: true,
            ..ScriptedNodeOptions::default()
        },
        "timed out",
    )
}

fn assert_native_capture_failure_reaps(
    options: ScriptedNodeOptions,
    expected_failure: &str,
) -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node =
        scripted_node_with_options(Arc::clone(&log), options, [QemuAsyncWaitOutcome::Completed])?;
    let mut checkpoint = checkpoint("indeterminate-native-save");
    checkpoint.virtual_time = node.synchronize_observed_time()?;
    let node_identity = node_id("vm-a");
    checkpoint.node_icounts.insert(
        node_identity.clone(),
        Icount {
            retired: checkpoint.virtual_time.ticks,
        },
    );

    // The current native hot-fork path uses the same post-save failure cleanup
    // as admitted descriptor capture, and must never resume an uncertain job.
    let error = node
        .capture_native_hot_fork_vmstate_paused(&node_identity, checkpoint.clone())
        .expect_err("indeterminate QMP save must reject native capture");

    let message = error.to_string();
    assert!(message.contains("save_checkpoint_vmstate"), "{message}");
    assert!(message.contains(expected_failure), "{message}");
    assert!(message.contains("terminated and reaped"), "{message}");
    assert!(node.child_reaped());
    assert_eq!(
        node.lifecycle_state(),
        QemuNodeLifecycleState::ShutdownRequested
    );
    assert_eq!(
        recorded(&log),
        vec![
            ChannelCall::ShmemCurrentIcount,
            ChannelCall::ShmemCurrentIcount,
            ChannelCall::HostCheckpointQuiesce,
            ChannelCall::QmpStop,
            ChannelCall::HostCheckpointClearWhileStopped,
            ChannelCall::ShmemCurrentIcount,
            ChannelCall::QmpExactSave(checkpoint.id),
            ChannelCall::PluginQuit,
            ChannelCall::QmpQuit,
        ]
    );

    Ok(())
}

#[test]
fn qemu_node_shutdown_continues_to_reap_when_plugin_quit_fails() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node(Arc::clone(&log), true, false, false)?;

    let report = node.shutdown_child()?;

    assert!(report.reaped);
    assert!(node.child_reaped());
    assert_eq!(
        report
            .failures
            .iter()
            .map(|failure| failure.rung)
            .collect::<Vec<_>>(),
        [QemuShutdownRung::ControlQuit]
    );
    assert_eq!(
        recorded(&log),
        vec![ChannelCall::PluginQuit, ChannelCall::QmpQuit]
    );
    assert_eq!(
        node.lifecycle_state(),
        QemuNodeLifecycleState::ShutdownRequested
    );

    Ok(())
}

#[test]
fn qemu_node_repeated_shutdown_is_idempotent_after_reap() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node(Arc::clone(&log), false, false, false)?;

    let first = node.shutdown_child()?;
    let first_log = recorded(&log);
    let second = node.shutdown_child()?;

    assert!(first.reaped);
    assert!(second.reaped);
    assert!(second.attempts.is_empty());
    assert!(second.failures.is_empty());
    assert_eq!(recorded(&log), first_log);
    assert_eq!(
        first_log,
        vec![ChannelCall::PluginQuit, ChannelCall::QmpQuit]
    );
    assert!(node.child_reaped());

    Ok(())
}

#[test]
fn qemu_node_retires_process_endpoints_after_normal_reap() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            track_process_endpoint_retirement: true,
            ..ScriptedNodeOptions::default()
        },
        [QemuAsyncWaitOutcome::Completed],
    )?;

    let report = node.shutdown_child()?;

    assert!(report.reaped);
    assert_eq!(
        recorded(&log),
        vec![
            ChannelCall::PluginQuit,
            ChannelCall::QmpQuit,
            ChannelCall::QmpRetireProcessScopedEndpoints,
        ]
    );
    Ok(())
}

#[test]
fn qemu_node_retires_process_endpoints_when_already_reaped() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            track_process_endpoint_retirement: true,
            ..ScriptedNodeOptions::default()
        },
        [QemuAsyncWaitOutcome::Completed],
    )?;

    assert!(node.shutdown_child()?.reaped);
    let second = node.shutdown_child()?;

    assert!(second.reaped);
    assert!(second.attempts.is_empty());
    assert_eq!(
        recorded(&log),
        vec![
            ChannelCall::PluginQuit,
            ChannelCall::QmpQuit,
            ChannelCall::QmpRetireProcessScopedEndpoints,
            ChannelCall::QmpRetireProcessScopedEndpoints,
        ]
    );
    Ok(())
}

#[test]
fn qemu_node_retires_process_endpoints_after_crash_reap() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            track_process_endpoint_retirement: true,
            ..ScriptedNodeOptions::default()
        },
        [QemuAsyncWaitOutcome::TimedOut],
    )?;

    let result = Backend::advance_to_horizon(
        &mut node,
        ExecutionHorizon {
            icount: Icount { retired: 31 },
        },
    );

    assert!(matches!(result, Err(BackendError::Rejected { .. })));
    assert!(node.child_reaped());
    assert_eq!(
        recorded(&log).last(),
        Some(&ChannelCall::QmpRetireProcessScopedEndpoints)
    );
    Ok(())
}

#[test]
fn qemu_node_retains_process_endpoints_when_reap_fails() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions {
            track_process_endpoint_retirement: true,
            ..ScriptedNodeOptions::default()
        },
        [QemuAsyncWaitOutcome::Completed],
    )?;

    // Reap the fixture's owned child before installing the controlled
    // externally parented process that remains alive through every rung.
    assert!(node.shutdown_child()?.reaped);
    node.child = QemuNodeProcessControl::External(Box::new(UnreapableExternalProcessControl));
    log.lock().unwrap().clear();

    let error = node
        .shutdown_child()
        .expect_err("an unreapable process must fail shutdown");

    let QemuNodeError::Shutdown {
        source: crate::QemuShutdownError::LeakedChild { report },
    } = error
    else {
        panic!("expected a leaked-child shutdown error, got {error:?}");
    };
    assert!(report.leaked);
    assert!(!report.reaped);
    assert_eq!(
        recorded(&log),
        vec![ChannelCall::PluginQuit, ChannelCall::QmpQuit]
    );
    Ok(())
}

#[test]
fn bounded_scheduler_preemption_rejects_externally_owned_process() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        Arc::clone(&log),
        ScriptedNodeOptions::default(),
        [QemuAsyncWaitOutcome::Completed],
    )?;
    assert!(node.shutdown_child()?.reaped);
    node.child = QemuNodeProcessControl::External(Box::new(UnreapableExternalProcessControl));

    let evidence = crate::BoundedSchedulerPreemptionEvidence::default();
    node.enable_bounded_scheduler_preemption(evidence.claim()?);
    let error = node
        .advance_to_ceiling_report(Icount { retired: 31 })
        .expect_err("externally owned process must be rejected before pidfd_open");

    assert!(matches!(
        error,
        QemuNodeError::BoundedSchedulerPreemptionTarget {
            target: QemuBoundedSchedulerPreemptionTargetError::ExternallyOwned,
        }
    ));
    assert!(evidence.snapshot().is_none());
    assert!(evidence.claim().is_err());
    Ok(())
}

#[test]
fn bounded_scheduler_preemption_rejects_reaped_direct_child() -> Result<(), Box<dyn Error>> {
    let log = shared_log();
    let mut node = scripted_node_with_options(
        log,
        ScriptedNodeOptions::default(),
        [QemuAsyncWaitOutcome::Completed],
    )?;
    assert!(node.shutdown_child()?.reaped);

    let evidence = crate::BoundedSchedulerPreemptionEvidence::default();
    node.enable_bounded_scheduler_preemption(evidence.claim()?);
    let error = node
        .advance_to_ceiling_report(Icount { retired: 31 })
        .expect_err("reaped direct child must be rejected before pidfd_open");

    assert!(matches!(
        error,
        QemuNodeError::BoundedSchedulerPreemptionTarget {
            target: QemuBoundedSchedulerPreemptionTargetError::AlreadyReaped,
        }
    ));
    assert!(evidence.snapshot().is_none());
    assert!(evidence.claim().is_err());
    Ok(())
}
