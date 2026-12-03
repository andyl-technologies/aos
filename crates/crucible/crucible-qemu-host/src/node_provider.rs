//! Apache-side `QEMU-SIM` provider binding [`QemuNode`] and [`crate::QemuNodeSet`]
//! to [`SimulationNode`] and the CNP/1 [`CnpServiceHandler`] surface.
//!
//! All operations stay strictly on the Apache-2.0 host side of the Crucible/QEMU
//! process boundary by delegating through [`SimulationBackend`] and child
//! supervision APIs without touching GPL-side plugin internals.

use std::collections::BTreeMap;

use crucible_engine::node_contract::{
    NodeCapabilities, NodeCheckpoint, NodeContractError, NodeStepOutcome, SimulationNode,
};
use crucible_engine::{
    AdvanceOutcome, BackendError, BackendPhysicalStop, BackendSnapshot, SimulationBackend,
    StepObservation, VirtualTime,
};
use crucible_node_format::{
    CaptureCheckpointRequest, CaptureCheckpointResponse, CaptureOwnerId, CnpErrorCode, ErrorFrame,
    ExactTiming, ExecutionOwnerId, Id, NodeDescriptor, NodeId as ContractNodeId, PauseRequest,
    PauseResponse, Position, ProviderKind, RestoreCheckpointRequest, RestoreCheckpointResponse,
    ShutdownRequest, ShutdownResponse, StepRequest, StepResponse, StepStopReason, Tick,
    TimingModel, U64, WorldActivationRequest, WorldActivationResponse, hash,
};
use crucible_node_transport::CnpServiceHandler;

use crate::QemuNode;

#[path = "node_provider_set.rs"]
mod set_provider;
pub use set_provider::QemuNodeSetProvider;

/// Host-side execution target bound beneath [`QemuSimulationNode`].
pub trait QemuNodeTarget {
    /// Advances the target node to `ceiling`.
    ///
    /// # Errors
    /// Propagates [`BackendError`] from the underlying QEMU driver.
    fn step_qemu_node(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError>;

    /// Returns the target node's current virtual time in picoseconds.
    fn current_virtual_time(&self) -> VirtualTime;

    /// Captures a backend snapshot at the current paused boundary.
    ///
    /// # Errors
    /// Propagates [`BackendError`] when snapshotting fails.
    fn capture_qemu_snapshot(&mut self) -> Result<BackendSnapshot, BackendError>;

    /// Restores a previously captured backend snapshot.
    ///
    /// # Errors
    /// Propagates [`BackendError`] when restoring fails.
    fn restore_qemu_snapshot(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError>;

    /// Terminates the underlying QEMU process cleanly.
    ///
    /// # Errors
    /// Propagates [`BackendError`] on shutdown failure.
    fn shutdown_qemu_node(&mut self) -> Result<(), BackendError>;
}

impl QemuNodeTarget for QemuNode {
    fn step_qemu_node(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        SimulationBackend::step_to(self, ceiling)
    }

    fn current_virtual_time(&self) -> VirtualTime {
        SimulationBackend::now(self)
    }

    fn capture_qemu_snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        SimulationBackend::snapshot(self)
    }

    fn restore_qemu_snapshot(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        SimulationBackend::restore(self, snapshot)
    }

    fn shutdown_qemu_node(&mut self) -> Result<(), BackendError> {
        self.shutdown_child()
            .map(|_| ())
            .map_err(BackendError::from)
    }
}

/// Thin Apache-side [`SimulationNode`] and CNP/1 adapter wrapping a [`QemuNode`].
pub struct QemuSimulationNode<T: QemuNodeTarget = QemuNode> {
    target: T,
    capabilities: NodeCapabilities,
    activated: bool,
    position: Position,
    snapshots: BTreeMap<Id, (Position, BackendSnapshot, NodeCheckpoint)>,
}

impl<T: QemuNodeTarget> QemuSimulationNode<T> {
    /// Wraps `target` under `node_id` with an exact `superdense-v1` capability.
    ///
    /// # Errors
    /// Returns [`NodeContractError`] if the derived [`NodeDescriptor`] is invalid.
    pub fn new(
        node_id: ContractNodeId,
        instruction_granularity_ps: u64,
        target: T,
    ) -> Result<Self, NodeContractError> {
        let capabilities =
            NodeCapabilities::new(build_qemu_descriptor(node_id, instruction_granularity_ps)?)?;
        let position = Position::at_ps(target.current_virtual_time().ticks);
        Ok(Self {
            target,
            capabilities,
            activated: false,
            position,
            snapshots: BTreeMap::new(),
        })
    }

    /// Borrows the wrapped QEMU target.
    #[must_use]
    pub const fn target(&self) -> &T {
        &self.target
    }

    /// Mutably borrows the wrapped QEMU target.
    pub fn target_mut(&mut self) -> &mut T {
        &mut self.target
    }

    fn check_node(&self, node_id: &ContractNodeId) -> Result<(), ErrorFrame> {
        if node_id != self.node_id() {
            return Err(ErrorFrame {
                code: CnpErrorCode::UnknownNode,
                message: format!("unknown QEMU-SIM node `{node_id}`"),
                retryable: false,
            });
        }
        Ok(())
    }

    fn require_active(&self) -> Result<(), NodeContractError> {
        if !self.activated {
            return Err(NodeContractError::NotActivated {
                node_id: self.node_id().clone(),
            });
        }
        Ok(())
    }
}

impl<T: QemuNodeTarget> SimulationNode for QemuSimulationNode<T> {
    fn node_id(&self) -> &ContractNodeId {
        &self.capabilities.descriptor().node_id
    }

    fn capabilities(&self) -> &NodeCapabilities {
        &self.capabilities
    }

    fn activate(
        &mut self,
        _world_id: &Id,
        _barrier_epoch: U64,
        initial_position: Position,
    ) -> Result<Position, NodeContractError> {
        if self.activated {
            return Err(NodeContractError::AlreadyActivated {
                node_id: self.node_id().clone(),
            });
        }
        let ticks = self
            .target
            .current_virtual_time()
            .ticks
            .max(initial_position.time_ps.get());
        self.position = Position::new(
            Tick::new(ticks),
            initial_position.microstep,
            initial_position.phase,
        );
        self.activated = true;
        Ok(self.position)
    }

    fn step_to(&mut self, target_ceiling: Position) -> Result<NodeStepOutcome, NodeContractError> {
        self.require_active()?;
        if target_ceiling < self.position {
            return Err(NodeContractError::TimingViolation {
                node_id: self.node_id().clone(),
                reason: "target_ceiling precedes current QEMU-SIM position".to_owned(),
            });
        }
        let start_ps = self.position.time_ps.get();
        let obs = self
            .target
            .step_qemu_node(VirtualTime {
                ticks: target_ceiling.time_ps.get(),
            })
            .map_err(|err| backend_err(self.node_id(), err))?;
        self.position = Position::new(
            Tick::new(obs.reached.ticks),
            target_ceiling.microstep,
            target_ceiling.phase,
        );
        let state_hash = hash(
            "cnp.qemu-step.v1",
            format!("{}:{}", self.node_id().as_str(), obs.reached.ticks).as_bytes(),
        )
        .ok();
        Ok(NodeStepOutcome {
            reached: self.position,
            stop_reason: map_stop_reason(&obs),
            steps_executed: U64::new(obs.reached.ticks.saturating_sub(start_ps)),
            state_hash,
        })
    }

    fn pause(&mut self) -> Result<Position, NodeContractError> {
        self.require_active()?;
        self.position.time_ps = Tick::new(self.target.current_virtual_time().ticks);
        Ok(self.position)
    }

    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &Id,
    ) -> Result<NodeCheckpoint, NodeContractError> {
        self.require_active()?;
        let snapshot = self
            .target
            .capture_qemu_snapshot()
            .map_err(|err| checkpoint_err(self.node_id(), err))?;
        let manifest_hash = hash(
            "cnp.qemu-ckpt.v1",
            snapshot.checkpoint.id.to_hex().as_bytes(),
        )
        .map_err(|err| checkpoint_err(self.node_id(), err))?;
        let ckpt = NodeCheckpoint {
            checkpoint_id: checkpoint_id.clone(),
            node_id: self.node_id().clone(),
            position: self.position,
            manifest_hash,
            blob: None,
        };
        self.snapshots.insert(
            checkpoint_id.clone(),
            (self.position, snapshot, ckpt.clone()),
        );
        Ok(ckpt)
    }

    fn restore_checkpoint(
        &mut self,
        checkpoint: &NodeCheckpoint,
    ) -> Result<Position, NodeContractError> {
        if checkpoint.node_id != *self.node_id() {
            return Err(checkpoint_err(
                self.node_id(),
                format!(
                    "checkpoint belongs to foreign node `{}`",
                    checkpoint.node_id
                ),
            ));
        }
        let Some((saved_pos, snapshot, saved_ckpt)) = self.snapshots.get(&checkpoint.checkpoint_id)
        else {
            return Err(checkpoint_err(
                self.node_id(),
                format!("unknown checkpoint `{}`", checkpoint.checkpoint_id),
            ));
        };
        if saved_ckpt.manifest_hash != checkpoint.manifest_hash {
            return Err(checkpoint_err(
                self.node_id(),
                "checkpoint manifest_hash mismatch",
            ));
        }
        let (restored_pos, snap) = (*saved_pos, snapshot.clone());
        self.target
            .restore_qemu_snapshot(&snap)
            .map_err(|err| checkpoint_err(self.node_id(), err))?;
        self.position = restored_pos;
        self.activated = true;
        Ok(self.position)
    }

    fn shutdown(&mut self) -> Result<(), NodeContractError> {
        self.target
            .shutdown_qemu_node()
            .map_err(|err| backend_err(self.node_id(), err))?;
        self.activated = false;
        Ok(())
    }
}

impl<T: QemuNodeTarget + Send> CnpServiceHandler for QemuSimulationNode<T> {
    fn provider_name(&self) -> &str {
        "crucible-qemu-sim"
    }

    fn descriptors(&self) -> Vec<NodeDescriptor> {
        vec![self.capabilities.descriptor().clone()]
    }

    fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let (ready, active_position, diagnostic) = match self.activate(
            &request.world_id,
            request.barrier_epoch,
            request.initial_position,
        ) {
            Ok(pos) => (true, pos, None),
            Err(err) => (false, request.initial_position, Some(err.to_string())),
        };
        Ok(WorldActivationResponse {
            world_id: request.world_id,
            barrier_epoch: request.barrier_epoch,
            node_id: request.node_id,
            ready,
            active_position,
            timing: self.capabilities.timing().clone(),
            diagnostic,
        })
    }

    fn step(&mut self, request: StepRequest) -> Result<StepResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let out = self
            .step_to(request.target_ceiling)
            .map_err(node_err_to_frame)?;
        Ok(StepResponse {
            node_id: request.node_id,
            reached: out.reached,
            stop_reason: out.stop_reason,
            steps_executed: out.steps_executed,
            state_hash: out.state_hash,
        })
    }

    fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let position = SimulationNode::pause(self).map_err(node_err_to_frame)?;
        Ok(PauseResponse {
            node_id: request.node_id,
            position,
        })
    }

    fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let ckpt = SimulationNode::capture_checkpoint(self, &request.checkpoint_id)
            .map_err(node_err_to_frame)?;
        Ok(CaptureCheckpointResponse {
            node_id: request.node_id,
            checkpoint_id: ckpt.checkpoint_id,
            position: ckpt.position,
            manifest_hash: ckpt.manifest_hash,
            blob: ckpt.blob,
        })
    }

    fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let handle = NodeCheckpoint {
            checkpoint_id: request.checkpoint_id.clone(),
            node_id: request.node_id.clone(),
            position: self.position,
            manifest_hash: request.manifest_hash,
            blob: request.blob,
        };
        let restored_position =
            SimulationNode::restore_checkpoint(self, &handle).map_err(node_err_to_frame)?;
        Ok(RestoreCheckpointResponse {
            node_id: request.node_id,
            checkpoint_id: request.checkpoint_id,
            restored_position,
        })
    }

    fn shutdown(&mut self, request: ShutdownRequest) -> Result<ShutdownResponse, ErrorFrame> {
        if let Some(node_id) = &request.node_id {
            self.check_node(node_id)?;
        }
        SimulationNode::shutdown(self).map_err(node_err_to_frame)?;
        Ok(ShutdownResponse {
            node_id: request.node_id,
            clean: true,
        })
    }
}

fn build_qemu_descriptor(
    node_id: ContractNodeId,
    instruction_granularity_ps: u64,
) -> Result<NodeDescriptor, NodeContractError> {
    let timing_err =
        |err: crucible_node_format::ContractError| NodeContractError::TimingViolation {
            node_id: node_id.clone(),
            reason: err.to_string(),
        };
    Ok(NodeDescriptor {
        execution_owner_id: ExecutionOwnerId::new(format!("exec/{}", node_id.as_str()))
            .map_err(&timing_err)?,
        capture_owner_id: CaptureOwnerId::new(format!("capture/{}", node_id.as_str()))
            .map_err(&timing_err)?,
        node_id,
        provider: ProviderKind::QemuSim,
        timing: TimingModel::Exact(ExactTiming::baseline(instruction_granularity_ps)),
        supports_checkpoint: true,
        supports_restore: true,
    })
}

fn backend_err(node_id: &ContractNodeId, reason: impl ToString) -> NodeContractError {
    NodeContractError::Backend {
        node_id: node_id.clone(),
        reason: reason.to_string(),
    }
}

fn checkpoint_err(node_id: &ContractNodeId, reason: impl ToString) -> NodeContractError {
    NodeContractError::Checkpoint {
        node_id: node_id.clone(),
        reason: reason.to_string(),
    }
}

fn map_stop_reason(obs: &StepObservation) -> StepStopReason {
    match obs.physical_stop {
        BackendPhysicalStop::NetworkOutput => StepStopReason::IoBoundary,
        BackendPhysicalStop::GuestSelectable
        | BackendPhysicalStop::CampaignMarker
        | BackendPhysicalStop::UnclassifiedPause => StepStopReason::Paused,
        BackendPhysicalStop::Horizon | BackendPhysicalStop::Idle => match obs.outcome {
            AdvanceOutcome::ReachedHorizon => StepStopReason::ReachedCeiling,
            AdvanceOutcome::Paused { .. } => StepStopReason::Paused,
        },
    }
}

fn node_err_to_frame(err: NodeContractError) -> ErrorFrame {
    let code = match &err {
        NodeContractError::NotActivated { .. } | NodeContractError::AlreadyActivated { .. } => {
            CnpErrorCode::InvalidState
        }
        NodeContractError::UnknownNode { .. } => CnpErrorCode::UnknownNode,
        NodeContractError::TimingViolation { .. } => CnpErrorCode::TimingMismatch,
        NodeContractError::Checkpoint { .. } => CnpErrorCode::NotFound,
        _ => CnpErrorCode::InternalError,
    };
    ErrorFrame {
        code,
        message: err.to_string(),
        retryable: false,
    }
}

#[cfg(test)]
#[path = "node_provider_tests.rs"]
mod tests;
