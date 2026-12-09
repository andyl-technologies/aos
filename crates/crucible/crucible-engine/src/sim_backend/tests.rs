//! Unit tests for the deterministic in-process simulation backend.

use super::*;
use crate::{NodeBlobRef, NodeId};

static ALLOW_ALL_SENDS: AllowAllSchedulerSendAuthorizer = AllowAllSchedulerSendAuthorizer;

struct AllowAllSchedulerSendAuthorizer;

impl SchedulerSendAuthorizer for AllowAllSchedulerSendAuthorizer {
    fn authorize_cross_node_send(
        &self,
        producer: &SchedulerNodeId,
        consumer: &SchedulerNodeId,
    ) -> Result<crate::SchedulerSendAuthorization, SchedulerError> {
        Ok(crate::SchedulerSendAuthorization {
            producer: producer.clone(),
            consumer: consumer.clone(),
            topology_epoch: 0,
        })
    }
}

#[test]
fn sim_backend_advances_and_fingerprints_deterministically() {
    let mut first = SimBackend::new();
    let mut second = SimBackend::new();
    let input = BackendInput {
        node: NodeId {
            name: String::from("node-a"),
        },
        payload: b"hello".to_vec(),
    };

    assert_eq!(first.deliver_input(input.clone()), Ok(()));
    assert_eq!(second.deliver_input(input), Ok(()));
    assert_eq!(
        first.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 25 },
        }),
        Ok(AdvanceOutcome::ReachedHorizon)
    );
    assert_eq!(
        second.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 25 },
        }),
        Ok(AdvanceOutcome::ReachedHorizon)
    );

    assert_eq!(
        Backend::fingerprint(&mut first),
        Backend::fingerprint(&mut second)
    );
}

#[test]
fn sim_backend_snapshots_and_restores_small_state() {
    let mut backend = SimBackend::new();
    assert_eq!(
        backend.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 7 },
        }),
        Ok(AdvanceOutcome::ReachedHorizon)
    );
    let checkpoint = match Backend::snapshot(&mut backend) {
        Ok(checkpoint) => checkpoint,
        Err(error) => panic!("snapshot should succeed: {error}"),
    };
    assert!(matches!(
        checkpoint.node_blob(&NodeId {
            name: String::from("sim"),
        }),
        Some(NodeBlobRef::CowDelta { .. })
    ));
    assert_eq!(
        backend.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 9 },
        }),
        Ok(AdvanceOutcome::ReachedHorizon)
    );

    assert_eq!(Backend::restore(&mut backend, &checkpoint), Ok(()));

    assert_eq!(backend.state().icount, Icount { retired: 7 });
}

#[test]
fn sim_backend_rejects_backward_advance_and_post_shutdown_mutation() {
    let mut backend = SimBackend::from_state(SimBackendState {
        icount: Icount { retired: 9 },
        delivered_inputs: Vec::new(),
        shutdown: false,
    });

    assert!(matches!(
        backend.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 8 },
        }),
        Err(BackendError::Rejected { .. })
    ));
    assert_eq!(Backend::shutdown(&mut backend), Ok(()));
    assert!(matches!(
        backend.advance_to_horizon(ExecutionHorizon {
            icount: Icount { retired: 10 },
        }),
        Err(BackendError::Rejected { message }) if message == "sim backend is shut down; cannot advance"
    ));
    assert!(matches!(
        backend.deliver_input(BackendInput {
            node: NodeId {
                name: String::from("node-a"),
            },
            payload: Vec::new(),
        }),
        Err(BackendError::Rejected { .. })
    ));
}

#[test]
fn sim_backend_rejects_unknown_checkpoint_deterministically() {
    let mut backend = SimBackend::new();
    let unknown = Checkpoint::new(
        ContentHash { bytes: [7; 32] },
        ContentHash::default(),
        CheckpointKind::Fat,
    );

    assert!(matches!(
        Backend::restore(&mut backend, &unknown),
        Err(BackendError::Rejected { message }) if message == "sim backend cannot restore unknown checkpoint"
    ));
}

#[test]
fn sim_backend_restorable_checkpoint_constructor_seeds_restore() {
    let mut unknown = Checkpoint::new(
        ContentHash { bytes: [7; 32] },
        ContentHash::default(),
        CheckpointKind::Fat,
    );
    unknown.virtual_time = VirtualTime { ticks: 3 };
    unknown.node_icounts.insert(
        NodeId {
            name: String::from("node-a"),
        },
        Icount { retired: 11 },
    );
    let mut backend = SimBackend::from_restorable_checkpoint(&unknown);

    assert_eq!(Backend::restore(&mut backend, &unknown), Ok(()));
    assert_eq!(backend.state().icount, Icount { retired: 11 });
}

#[test]
fn sim_backend_satisfies_simulation_backend_trait() {
    let mut backend = SimBackend::new();
    let ceiling = VirtualTime { ticks: 13 };

    let observation = match SimulationBackend::step_to(&mut backend, ceiling) {
        Ok(observation) => observation,
        Err(error) => panic!("sim backend should advance through trait: {error}"),
    };
    assert_eq!(observation.reached, ceiling);
    assert_eq!(SimulationBackend::now(&backend), ceiling);

    assert!(matches!(
        SimulationBackend::apply(
            &mut backend,
            &BackendEffect::Noop,
            VirtualTime { ticks: ceiling.ticks - 1 },
        ),
        Err(BackendError::Rejected { message })
            if message.contains("does not match scheduler time")
    ));
    if let Err(error) = SimulationBackend::apply(
        &mut backend,
        &BackendEffect::DeliverInput(BackendInput {
            node: NodeId {
                name: String::from("node-a"),
            },
            payload: b"input".to_vec(),
        }),
        ceiling,
    ) {
        panic!("sim backend should accept delivered input through trait: {error}");
    }
    let snapshot = match SimulationBackend::snapshot(&mut backend) {
        Ok(snapshot) => snapshot,
        Err(error) => panic!("sim backend should snapshot through trait: {error}"),
    };
    if let Err(error) = SimulationBackend::step_to(&mut backend, VirtualTime { ticks: 21 }) {
        panic!("sim backend should advance after snapshot: {error}");
    }
    if let Err(error) = SimulationBackend::restore(&mut backend, &snapshot) {
        panic!("sim backend should restore through trait: {error}");
    }
    assert_eq!(SimulationBackend::now(&backend), ceiling);
    let sample = match SimulationBackend::fingerprint(
        &mut backend,
        NodeId {
            name: String::from("node-a"),
        },
    ) {
        Ok(sample) => sample,
        Err(error) => panic!("sim backend should fingerprint through trait: {error}"),
    };
    assert_eq!(sample.at, ceiling);
}

#[test]
fn sim_double_rejects_gdbstub_capability_with_typed_error() {
    let mut double = match SimDouble::new(SimDoubleConfig::default()) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    let listen = match GdbListen::new("127.0.0.1:9000") {
        Ok(listen) => listen,
        Err(error) => panic!("test listen endpoint should be valid: {error}"),
    };
    let error = SimulationBackend::open_gdbstub(
        &mut double,
        NodeId {
            name: String::from("node-a"),
        },
        listen,
    )
    .expect_err("SimDouble must not fake a gdbstub");

    assert_eq!(
        error,
        BackendError::Unsupported {
            capability: "open_gdbstub",
        }
    );
}

#[test]
fn sim_double_speaks_real_control_protocol_lifecycle() {
    let mut double = match SimDouble::new(SimDoubleConfig::default()) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    let hello =
        match crucible_qemu_protocol::control_decode_plugin_msg(&double.plugin_hello_frame()) {
            Ok(hello) => hello,
            Err(error) => panic!("sim double hello should decode: {error}"),
        };

    assert_eq!(
        hello,
        PluginMsg::Hello {
            proto_version: CONTROL_PROTOCOL_VERSION,
            abi_version: ABI_VERSION,
        }
    );

    let hello_ack = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::HelloAck {
        proto_version: CONTROL_PROTOCOL_VERSION,
        abi_version: ABI_VERSION,
        slot_index: 0,
        node_count: double.shmem_layout().node_count,
    });
    assert_eq!(double.accept_host_control_frame(&hello_ack), Ok(None));

    let setup = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::Setup {
        region_len: double.shmem_layout().region_size,
    });
    let setup_ack = match double.accept_host_control_frame(&setup) {
        Ok(Some(frame)) => frame,
        Ok(None) => panic!("setup should produce a SetupAck frame"),
        Err(error) => panic!("setup should succeed: {error}"),
    };
    let decoded_setup_ack = match crucible_qemu_protocol::control_decode_plugin_msg(&setup_ack) {
        Ok(message) => message,
        Err(error) => panic!("setup ack should decode: {error}"),
    };

    assert_eq!(
        decoded_setup_ack,
        PluginMsg::SetupAck {
            status: SETUP_ACK_STATUS_READY,
        }
    );
    assert_eq!(double.control_events().len(), 2);
    assert_eq!(double.shmem_header_snapshot().abi_version, ABI_VERSION);
    assert_eq!(
        double.shmem_header_snapshot().region_size,
        double.shmem_layout().region_size
    );
}

#[test]
fn host_observable_schedule_bytes_are_stable_and_field_sensitive() {
    let baseline = vec![
        SimDoubleHostScheduleEvent::HorizonAdvance {
            from_icount: 0,
            requested_icount: 10,
            reached_icount: 7,
            outcome: AdvanceOutcome::Paused {
                at: Icount { retired: 7 },
            },
        },
        SimDoubleHostScheduleEvent::FrameDelivery {
            src_slot: 1,
            sequence: 2,
            delivery_icount: 7,
            payload: b"frame".to_vec(),
        },
    ];
    let mut changed = baseline.clone();
    changed[1] = SimDoubleHostScheduleEvent::FrameDelivery {
        src_slot: 1,
        sequence: 2,
        delivery_icount: 8,
        payload: b"frame".to_vec(),
    };

    assert_eq!(
        sim_double_host_schedule_canonical_bytes(&baseline),
        sim_double_host_schedule_canonical_bytes(&baseline)
    );
    assert_ne!(
        sim_double_host_schedule_canonical_bytes(&baseline),
        sim_double_host_schedule_canonical_bytes(&changed)
    );
}

#[test]
fn sim_double_runs_script_through_real_spsc_ring_and_fingerprint() {
    let script = SimInstructionScript::new(vec![SimInstructionStep {
        instruction_budget: 5,
        outbound_frames: vec![SimOutboundFrame {
            dst_slot: crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
            delivery_icount: 5,
            payload: b"guest-to-router".to_vec(),
        }],
    }]);
    let config = SimDoubleConfig {
        script,
        ..SimDoubleConfig::default()
    };
    let mut first = match SimDouble::new(config.clone()) {
        Ok(double) => double,
        Err(error) => panic!("first sim double should construct: {error}"),
    };
    let mut second = match SimDouble::new(config) {
        Ok(double) => double,
        Err(error) => panic!("second sim double should construct: {error}"),
    };

    for double in [&mut first, &mut second] {
        complete_sim_double_setup(double);
        if let Err(error) = double.enqueue_inbound_frame(
            crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
            5,
            b"router-to-guest",
        ) {
            panic!("inbound frame should enqueue: {error}");
        }
        assert_eq!(
            double.advance_scripted_quantum(
                ExecutionHorizon {
                    icount: Icount { retired: 10 },
                },
                &ALLOW_ALL_SENDS
            ),
            Ok(AdvanceOutcome::Paused {
                at: Icount { retired: 5 },
            })
        );
        assert_eq!(double.backend_state().icount, Icount { retired: 5 });
        assert_eq!(double.delivered_frames().len(), 1);
        assert_eq!(double.delivered_frames()[0].payload, b"router-to-guest");
        assert_eq!(
            double.synthetic_register_file(),
            [5, 1, 2, 1],
            "synthetic register file should be a pure function of script state"
        );
    }

    assert_eq!(
        first.synthetic_fingerprint(),
        second.synthetic_fingerprint()
    );
}

#[test]
fn sim_double_rejects_bad_protocol_and_region_shape() {
    let mut double = match SimDouble::new(SimDoubleConfig::default()) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    let bad_version = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::HelloAck {
        proto_version: CONTROL_PROTOCOL_VERSION + 1,
        abi_version: ABI_VERSION,
        slot_index: 0,
        node_count: double.shmem_layout().node_count,
    });
    assert!(matches!(
        double.accept_host_control_frame(&bad_version),
        Err(SimDoubleError::Handshake {
            source: HandshakeError::ProtocolVersionMismatch { .. },
        })
    ));

    let mut double = match SimDouble::new(SimDoubleConfig::default()) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    accept_hello_ack(&mut double);
    let setup = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::Setup {
        region_len: double.shmem_layout().region_size + 1,
    });
    assert!(matches!(
        double.accept_host_control_frame(&setup),
        Err(SimDoubleError::SetupRegion {
            source: RegionSetupValidationError::RegionLengthMismatch { .. },
        })
    ));

    assert!(matches!(
        SimDouble::new(SimDoubleConfig {
            slot_index: 1,
            ..SimDoubleConfig::default()
        }),
        Err(SimDoubleError::SlotOutOfRange { .. })
    ));
}

#[test]
fn sim_double_rejects_out_of_order_control_lifecycle() {
    let mut double = match SimDouble::new(SimDoubleConfig::default()) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    let setup = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::Setup {
        region_len: double.shmem_layout().region_size,
    });

    assert!(matches!(
        double.accept_host_control_frame(&setup),
        Err(SimDoubleError::ControlLifecycle {
            source: ControlLifecycleError::UnexpectedEvent { .. },
        })
    ));
}

#[test]
fn sim_double_does_not_advance_past_pending_inbound_delivery() {
    let script = SimInstructionScript::new(vec![SimInstructionStep::budget(8)]);
    let mut double = match SimDouble::new(SimDoubleConfig {
        script,
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);

    if let Err(error) =
        double.enqueue_inbound_frame(crucible_qemu_shmem::SLOT_NET_ROUTER as u32, 4, b"due")
    {
        panic!("inbound frame should enqueue: {error}");
    }

    assert_eq!(
        double.advance_scripted_quantum(
            ExecutionHorizon {
                icount: Icount { retired: 10 },
            },
            &ALLOW_ALL_SENDS
        ),
        Ok(AdvanceOutcome::Paused {
            at: Icount { retired: 4 },
        })
    );
    assert_eq!(double.backend_state().icount, Icount { retired: 4 });
    assert_eq!(double.delivered_frames()[0].delivery_icount, 4);
}

#[test]
fn sim_double_delivers_inbound_frames_by_canonical_key() {
    let mut double = match SimDouble::new(SimDoubleConfig {
        script: SimInstructionScript::new(vec![SimInstructionStep::budget(5)]),
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);

    for (src_slot, payload) in [
        (
            crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
            b"net".as_slice(),
        ),
        (crucible_qemu_shmem::SLOT_BLK_IO as u32, b"blk".as_slice()),
        (crucible_qemu_shmem::SLOT_9P_IO as u32, b"ninep".as_slice()),
    ] {
        if let Err(error) = double.enqueue_inbound_frame_with_sequence(src_slot, 0, 5, payload) {
            panic!("inbound frame should enqueue: {error}");
        }
    }

    assert_eq!(
        double.advance_scripted_quantum(
            ExecutionHorizon {
                icount: Icount { retired: 5 },
            },
            &ALLOW_ALL_SENDS
        ),
        Ok(AdvanceOutcome::ReachedHorizon)
    );
    let payloads = double
        .delivered_frames()
        .iter()
        .map(|frame| frame.payload.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(
        payloads,
        vec![b"ninep".as_slice(), b"blk".as_slice(), b"net".as_slice()]
    );
}

#[test]
fn sim_double_rejects_outbound_sequence_overflow_like_real_plugin_tx() {
    let mut double = match SimDouble::new(SimDoubleConfig {
        script: SimInstructionScript::new(vec![SimInstructionStep {
            instruction_budget: 1,
            outbound_frames: vec![SimOutboundFrame {
                dst_slot: crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
                delivery_icount: 1,
                payload: b"overflow".to_vec(),
            }],
        }]),
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);
    double.next_outbound_sequence = u32::MAX;

    assert_eq!(
        double.advance_scripted_quantum(
            ExecutionHorizon {
                icount: Icount { retired: 1 },
            },
            &ALLOW_ALL_SENDS
        ),
        Err(SimDoubleError::OutboundSequenceOverflow { sequence: u32::MAX })
    );
    assert_eq!(double.next_outbound_sequence, u32::MAX);
    assert!(
        !double
            .host_observable_schedule()
            .iter()
            .any(|event| matches!(event, SimDoubleHostScheduleEvent::FrameEmission { .. }))
    );
}

#[test]
fn sim_double_outbound_enqueue_uses_scheduler_send_authorizer() {
    let mut double = match SimDouble::new(SimDoubleConfig {
        script: SimInstructionScript::new(vec![SimInstructionStep {
            instruction_budget: 1,
            outbound_frames: vec![SimOutboundFrame {
                dst_slot: crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
                delivery_icount: 1,
                payload: b"frozen".to_vec(),
            }],
        }]),
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);
    let scheduler = pending_sim_topology_scheduler();

    let result = double.advance_scripted_quantum(
        ExecutionHorizon {
            icount: Icount { retired: 1 },
        },
        &scheduler,
    );

    assert!(matches!(
        &result,
        Err(SimDoubleError::SchedulerSendAuthorization { .. })
    ));
    assert!(
        result
            .expect_err("send should be frozen")
            .to_string()
            .contains("cross-node sends frozen")
    );
    assert_eq!(double.next_outbound_sequence, 0);
    assert!(
        !double
            .host_observable_schedule()
            .iter()
            .any(|event| matches!(event, SimDoubleHostScheduleEvent::FrameEmission { .. }))
    );
}

#[test]
fn sim_double_satisfies_simulation_backend_trait() {
    let mut double = match SimDouble::new(SimDoubleConfig {
        script: SimInstructionScript::new(vec![
            SimInstructionStep {
                instruction_budget: 5,
                outbound_frames: Vec::new(),
            },
            SimInstructionStep {
                instruction_budget: 1,
                outbound_frames: Vec::new(),
            },
            SimInstructionStep {
                instruction_budget: 100,
                outbound_frames: Vec::new(),
            },
        ]),
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);
    let ceiling = VirtualTime { ticks: 5 };

    let observation = match SimulationBackend::step_to(&mut double, ceiling) {
        Ok(observation) => observation,
        Err(error) => panic!("sim double should advance through trait: {error}"),
    };

    assert_eq!(observation.reached, ceiling);
    assert_eq!(SimulationBackend::now(&double), ceiling);
    let sample = match SimulationBackend::fingerprint(
        &mut double,
        NodeId {
            name: String::from("slot-0"),
        },
    ) {
        Ok(sample) => sample,
        Err(error) => panic!("sim double should fingerprint through trait: {error}"),
    };
    assert_eq!(sample.node.name, "slot-0");
    assert_eq!(sample.at, ceiling);

    assert!(matches!(
        SimulationBackend::apply(
            &mut double,
            &BackendEffect::Noop,
            VirtualTime { ticks: ceiling.ticks - 1 },
        ),
        Err(BackendError::Rejected { message })
            if message.contains("does not match scheduler time")
    ));
    let snapshot = match SimulationBackend::snapshot(&mut double) {
        Ok(snapshot) => snapshot,
        Err(error) => panic!("sim double should snapshot through trait: {error}"),
    };
    if let Err(error) = SimulationBackend::step_to(&mut double, VirtualTime { ticks: 6 }) {
        panic!("sim double should advance after snapshot: {error}");
    }
    let advanced = match SimulationBackend::fingerprint(
        &mut double,
        NodeId {
            name: String::from("slot-0"),
        },
    ) {
        Ok(sample) => sample,
        Err(error) => panic!("sim double should fingerprint after advance: {error}"),
    };
    assert_ne!(advanced.fingerprint, sample.fingerprint);

    if let Err(error) = SimulationBackend::restore(&mut double, &snapshot) {
        panic!("sim double should restore through trait: {error}");
    }
    assert_eq!(SimulationBackend::now(&double), ceiling);
    let restored = match SimulationBackend::fingerprint(
        &mut double,
        NodeId {
            name: String::from("slot-0"),
        },
    ) {
        Ok(sample) => sample,
        Err(error) => panic!("sim double should fingerprint after restore: {error}"),
    };
    assert_eq!(restored.fingerprint, sample.fingerprint);

    let replayed_step = match SimulationBackend::step_to(&mut double, VirtualTime { ticks: 15 }) {
        Ok(observation) => observation,
        Err(error) => panic!("sim double should replay restored script cursor: {error}"),
    };
    assert_eq!(replayed_step.reached, VirtualTime { ticks: 6 });
    assert!(matches!(
        replayed_step.outcome,
        AdvanceOutcome::Paused {
            at: Icount { retired: 6 },
        }
    ));
}

#[test]
fn sim_double_simulation_backend_rejects_outbound_without_scheduler_authorization() {
    let mut double = match SimDouble::new(SimDoubleConfig {
        script: SimInstructionScript::new(vec![SimInstructionStep {
            instruction_budget: 1,
            outbound_frames: vec![SimOutboundFrame {
                dst_slot: crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
                delivery_icount: 3,
                payload: b"blocked".to_vec(),
            }],
        }]),
        ..SimDoubleConfig::default()
    }) {
        Ok(double) => double,
        Err(error) => panic!("sim double should construct: {error}"),
    };
    complete_sim_double_setup(&mut double);

    let error = SimulationBackend::step_to(&mut double, VirtualTime { ticks: 1 })
        .expect_err("trait step must not authorize cross-node sends itself");

    assert!(
        error
            .to_string()
            .contains("lacks scheduler send authorization")
    );
    assert_eq!(double.next_outbound_sequence, 0);
    assert!(
        !double
            .host_observable_schedule()
            .iter()
            .any(|event| matches!(event, SimDoubleHostScheduleEvent::FrameEmission { .. }))
    );
}

fn pending_sim_topology_scheduler() -> crate::SingleScheduler {
    let producer = sim_scheduler_node_for_slot(0);
    let consumer = sim_scheduler_node_for_slot(crucible_qemu_shmem::SLOT_NET_ROUTER as u32);
    let scenario = crate::SchedulerLivenessScenario::from_canonical_material(
        "sim-double-send-freeze",
        8,
        crate::SimInstant { ticks: 40 },
        vec![crate::SchedulerScenarioNode {
            id: producer.clone(),
            counter: crate::NodeCounter { ticks: 0 },
            activity: crate::SchedulerNodeActivity::Runnable,
            network_lookahead: crate::NetworkLookahead::Infinite,
            exact_local_event: crate::ExactLocalEvent::NoArmedTimer,
        }],
        Vec::new(),
    )
    .with_effective_topology_edges(vec![crate::SchedulerLookaheadEdge::new(
        producer.clone(),
        consumer.clone(),
        crate::SimDuration { ticks: 20 },
    )]);
    let mut scheduler = crate::SingleScheduler::new(scenario).expect("scenario should build");
    scheduler
        .schedule_topology_change(crate::SchedulerTopologyChange::new(
            1,
            crate::SchedulerTopologyChangeTrigger::LatencyChange,
            vec![crate::SchedulerLookaheadEdge::new(
                producer,
                consumer,
                crate::SimDuration { ticks: 5 },
            )],
        ))
        .expect("future topology change should enqueue");
    scheduler
}

fn complete_sim_double_setup(double: &mut SimDouble) {
    accept_hello_ack(double);
    let setup = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::Setup {
        region_len: double.shmem_layout().region_size,
    });
    match double.accept_host_control_frame(&setup) {
        Ok(Some(_setup_ack)) => {}
        Ok(None) => panic!("setup should produce a SetupAck frame"),
        Err(error) => panic!("setup should succeed: {error}"),
    }
}

fn accept_hello_ack(double: &mut SimDouble) {
    let hello_ack = crucible_qemu_protocol::control_encode_host_msg(&HostMsg::HelloAck {
        proto_version: CONTROL_PROTOCOL_VERSION,
        abi_version: ABI_VERSION,
        slot_index: 0,
        node_count: double.shmem_layout().node_count,
    });
    if let Err(error) = double.accept_host_control_frame(&hello_ack) {
        panic!("hello ack should succeed: {error}");
    }
}
