//! Unit tests for the Apache-side QEMU-SIM [`SimulationNode`] and CNP/1 adapter.

use std::collections::BTreeMap;
use std::error::Error;

use crucible_engine::node_contract::{BarrierState, WorldActivationBarrier};
use crucible_engine::{
    AdvanceOutcome, BackendError, BackendSnapshot, Checkpoint, CheckpointKind, ContentHash,
    StepObservation, VirtualTime,
};
use crucible_node_format::{
    Id, NodeId as ContractNodeId, Position, ShutdownRequest, StepRequest, U64,
    WorldActivationRequest,
};
use crucible_node_transport::{CnpClient, CnpServer, PeerCredPolicy, TransportLimits};

use super::{QemuNodeTarget, QemuSimulationNode};

type TestResult = Result<(), Box<dyn Error>>;

struct FakeQemuTarget {
    ticks: u64,
    snapshots: BTreeMap<ContentHash, u64>,
}

impl QemuNodeTarget for FakeQemuTarget {
    fn step_qemu_node(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        self.ticks = ceiling.ticks;
        Ok(StepObservation::from_advance_outcome(
            ceiling,
            AdvanceOutcome::ReachedHorizon,
        ))
    }

    fn current_virtual_time(&self) -> VirtualTime {
        VirtualTime { ticks: self.ticks }
    }

    fn capture_qemu_snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        let material = self.ticks.to_string();
        let id = ContentHash::from_canonical_material("test.qemu.snap", &material);
        self.snapshots.insert(id, self.ticks);
        Ok(BackendSnapshot::new(Checkpoint::new(
            id,
            id,
            CheckpointKind::Thin,
        )))
    }

    fn restore_qemu_snapshot(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        self.ticks =
            *self
                .snapshots
                .get(&snapshot.checkpoint.id)
                .ok_or_else(|| BackendError::Rejected {
                    message: "missing snapshot".to_owned(),
                })?;
        Ok(())
    }

    fn shutdown_qemu_node(&mut self) -> Result<(), BackendError> {
        Ok(())
    }
}

#[test]
fn qemu_provider_drives_barrier_and_cnp_socket_round_trip() -> TestResult {
    let node_id = ContractNodeId::new("node/qemu-sim-0")?;
    let target = FakeQemuTarget {
        ticks: 0,
        snapshots: BTreeMap::new(),
    };
    let node = QemuSimulationNode::new(node_id.clone(), 1_000, target)?;
    let mut barrier = WorldActivationBarrier::new(Id::new("world/qemu")?, U64::new(1));
    barrier.register_node(Box::new(node))?;
    assert!(barrier.activate_all(Position::ZERO).is_ok());
    assert_eq!(
        barrier
            .step_node(&node_id, Position::at_ps(25_000))?
            .reached
            .time_ps
            .get(),
        25_000
    );
    let ckpt = barrier.capture_node_checkpoint(&node_id, &Id::new("ckpt/0")?)?;
    barrier.step_node(&node_id, Position::at_ps(90_000))?;
    assert_eq!(
        barrier.restore_node_checkpoint(&ckpt)?.time_ps.get(),
        25_000
    );
    barrier.shutdown_all()?;
    assert_eq!(barrier.state(), BarrierState::ShutDown);

    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("qemu.sock");
    let handler = QemuSimulationNode::new(
        node_id.clone(),
        1_000,
        FakeQemuTarget {
            ticks: 0,
            snapshots: BTreeMap::new(),
        },
    )?;
    let handle = CnpServer::bind(
        &sock,
        TransportLimits::default(),
        PeerCredPolicy::same_uid(),
    )?
    .spawn(Box::new(handler))?;
    let mut client = CnpClient::connect(
        handle.socket_path(),
        "qemu-coord",
        TransportLimits::default(),
        &PeerCredPolicy::same_uid(),
    )?;
    assert_eq!(client.handshake().provider_name, "crucible-qemu-sim");
    assert!(
        client
            .activate_world(WorldActivationRequest {
                world_id: Id::new("world/cnp")?,
                barrier_epoch: U64::new(1),
                node_id: node_id.clone(),
                initial_position: Position::ZERO,
                config_ref: None,
            })?
            .ready
    );
    assert_eq!(
        client
            .step(StepRequest {
                node_id,
                target_ceiling: Position::at_ps(15_000),
                max_quantum_ps: None,
            })?
            .reached
            .time_ps
            .get(),
        15_000
    );
    assert!(
        client
            .shutdown(ShutdownRequest {
                node_id: None,
                reason: None,
            })?
            .clean
    );
    handle.stop();
    Ok(())
}
