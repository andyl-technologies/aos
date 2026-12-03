//! Backend-neutral [`SimulationNode`] trait and lifecycle value types.

use crucible_node_format::{
    ContentRef, HashRef, Id, NodeDescriptor, NodeId as ContractNodeId, Position, StepStopReason,
    TimingModel, U64, Validate,
};

/// Errors produced by [`SimulationNode`] lifecycle and barrier operations.
#[derive(Debug, thiserror::Error)]
pub enum NodeContractError {
    /// Operation requires an activated node, but the node is not active.
    #[error("simulation node `{node_id}` is not activated")]
    NotActivated {
        /// Logical node identifier.
        node_id: ContractNodeId,
    },

    /// Node was already activated or barrier has already transitioned.
    #[error("simulation node `{node_id}` is already activated")]
    AlreadyActivated {
        /// Logical node identifier.
        node_id: ContractNodeId,
    },

    /// Duplicate logical node registration in a world barrier.
    #[error("duplicate simulation node `{node_id}`")]
    DuplicateNode {
        /// Conflicting node identifier.
        node_id: ContractNodeId,
    },

    /// Unknown logical node identifier requested from a barrier.
    #[error("unknown simulation node `{node_id}`")]
    UnknownNode {
        /// Missing node identifier.
        node_id: ContractNodeId,
    },

    /// Timing schema or ceiling violated the node's exact or quantized contract.
    #[error("timing violation on node `{node_id}`: {reason}")]
    TimingViolation {
        /// Node whose timing contract rejected the request.
        node_id: ContractNodeId,
        /// Explains the misalignment or monotonicity violation.
        reason: String,
    },

    /// Node activation failed during whole-world activation.
    #[error("activation failed on node `{node_id}`: {reason}")]
    ActivationFailed {
        /// Node that failed activation.
        node_id: ContractNodeId,
        /// Diagnostic returned by the provider.
        reason: String,
    },

    /// Checkpoint capture or restore is unsupported or failed integrity checks.
    #[error("checkpoint error on node `{node_id}`: {reason}")]
    Checkpoint {
        /// Node reporting the checkpoint failure.
        node_id: ContractNodeId,
        /// Explains why capture or restore failed.
        reason: String,
    },

    /// Whole-world barrier is not in the [`super::BarrierState::Active`] state.
    #[error("world activation barrier is not active: {reason}")]
    BarrierNotActive {
        /// Explains the current barrier state.
        reason: String,
    },

    /// Backend execution or transport error.
    #[error("simulation node `{node_id}` backend error: {reason}")]
    Backend {
        /// Node reporting the backend error.
        node_id: ContractNodeId,
        /// Underlying error description.
        reason: String,
    },
}

/// Validated capability view for one [`SimulationNode`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeCapabilities {
    descriptor: NodeDescriptor,
}

impl NodeCapabilities {
    /// Validates and wraps a portable [`NodeDescriptor`].
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError::TimingViolation`] if the descriptor fails
    /// local schema validation.
    pub fn new(descriptor: NodeDescriptor) -> Result<Self, NodeContractError> {
        descriptor
            .validate()
            .map_err(|err| NodeContractError::TimingViolation {
                node_id: descriptor.node_id.clone(),
                reason: err.to_string(),
            })?;
        Ok(Self { descriptor })
    }

    /// Returns the underlying portable [`NodeDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &NodeDescriptor {
        &self.descriptor
    }

    /// Returns the advertised exact or quantized [`TimingModel`].
    #[must_use]
    pub const fn timing(&self) -> &TimingModel {
        &self.descriptor.timing
    }

    /// Reports whether this node executes with exact virtual-time precision.
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        self.descriptor.timing.is_exact()
    }

    /// Reports whether this node executes in quantized coordinator windows.
    #[must_use]
    pub const fn is_quantized(&self) -> bool {
        self.descriptor.timing.is_quantized()
    }
}

/// Outcome returned by [`SimulationNode::step_to`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStepOutcome {
    /// Coordinate reached when the step stopped.
    pub reached: Position,
    /// Classification of the stop boundary.
    pub stop_reason: StepStopReason,
    /// Backend-reported execution work performed during this step.
    pub steps_executed: U64,
    /// Optional content-addressed state fingerprint at the stop boundary.
    pub state_hash: Option<HashRef>,
}

/// Content-addressed checkpoint handle returned by
/// [`SimulationNode::capture_checkpoint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeCheckpoint {
    /// Coordinator-assigned checkpoint identifier.
    pub checkpoint_id: Id,
    /// Node whose state was captured.
    pub node_id: ContractNodeId,
    /// Exact superdense coordinate of the captured state.
    pub position: Position,
    /// BLAKE3 identity of the checkpoint manifest.
    pub manifest_hash: HashRef,
    /// Optional opaque checkpoint blob reference.
    pub blob: Option<ContentRef>,
}

/// Backend-neutral simulation node contract implemented by QEMU-SIM,
/// gem5+DMTCP, opt-in KVM quantized, and remote CNP/1 node providers.
///
/// The trait intentionally omits [`Send`] so thread-affine local VM handles
/// (such as live QEMU channels) can implement it without interior locking.
pub trait SimulationNode {
    /// Returns the logical node identifier for this node.
    fn node_id(&self) -> &ContractNodeId;

    /// Returns validated timing and checkpoint capabilities for this node.
    fn capabilities(&self) -> &NodeCapabilities;

    /// Activates the node as part of a whole-world activation barrier.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if the node cannot initialize cleanly at
    /// `initial_position`.
    fn activate(
        &mut self,
        world_id: &Id,
        barrier_epoch: U64,
        initial_position: Position,
    ) -> Result<Position, NodeContractError>;

    /// Advances the node up to `target_ceiling`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if the node is inactive, `target_ceiling`
    /// violates monotonicity or quantized grid alignment, or execution fails.
    fn step_to(&mut self, target_ceiling: Position) -> Result<NodeStepOutcome, NodeContractError>;

    /// Pauses the node at a coherent boundary and returns its paused position.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if the node is inactive or pausing fails.
    fn pause(&mut self) -> Result<Position, NodeContractError>;

    /// Captures a content-addressed checkpoint at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if checkpointing is unsupported or fails.
    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &Id,
    ) -> Result<NodeCheckpoint, NodeContractError>;

    /// Restores the node to a previously captured [`NodeCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if restore is unsupported, the checkpoint
    /// belongs to another node, or integrity verification fails.
    fn restore_checkpoint(
        &mut self,
        checkpoint: &NodeCheckpoint,
    ) -> Result<Position, NodeContractError>;

    /// Shuts down the node and releases all owned resources cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if teardown fails.
    fn shutdown(&mut self) -> Result<(), NodeContractError>;
}
