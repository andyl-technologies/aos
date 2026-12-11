//! Whole-world multi-node activation barrier coordinating heterogeneous exact
//! and quantized [`SimulationNode`] instances with fail-closed rollback.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use crucible_node_format::{Id, NodeId as ContractNodeId, Position, U64};

use crate::formal_trace::{FormalEventSink, FormalTraceEvent, TraceChannel};

use super::node::{NodeCheckpoint, NodeContractError, NodeStepOutcome, SimulationNode};

/// Explicit lifecycle state of a [`WorldActivationBarrier`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarrierState {
    /// Nodes are registered but whole-world activation has not yet run.
    Pending,
    /// Every registered node activated cleanly and stepping is permitted.
    Active,
    /// Activation failed on one node and all previously activated nodes were
    /// torn down in reverse deterministic order.
    RolledBack,
    /// The active world was shut down cleanly.
    ShutDown,
}

/// Counts of exact versus quantized nodes participating in a world.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorldTimingSummary {
    /// Number of exact-timing nodes in the world.
    pub exact_nodes: usize,
    /// Number of quantized-timing nodes in the world.
    pub quantized_nodes: usize,
}

impl WorldTimingSummary {
    /// Reports whether the world mixes exact and quantized nodes.
    #[must_use]
    pub const fn is_heterogeneous(self) -> bool {
        self.exact_nodes > 0 && self.quantized_nodes > 0
    }
}

/// Receipt proving every node crossed the whole-world activation barrier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldActivationReceipt {
    /// World instance identifier.
    pub world_id: Id,
    /// Barrier epoch completed.
    pub barrier_epoch: U64,
    /// Exact vs quantized composition of the activated world.
    pub timing_summary: WorldTimingSummary,
    /// Starting coordinate reported by each node in ascending `NodeId` order.
    pub active_positions: BTreeMap<ContractNodeId, Position>,
}

/// Detailed failure report emitted when whole-world activation fails and rolls
/// back all previously activated nodes.
#[derive(Debug, thiserror::Error)]
#[error("world activation failed on node `{failed_node}`: {cause}")]
pub struct WorldActivationFailure {
    /// Node whose activation failed.
    pub failed_node: ContractNodeId,
    /// Underlying activation error.
    pub cause: NodeContractError,
    /// Nodes that had activated prior to the failure and were shut down during
    /// fail-closed rollback, recorded in rollback order (reverse activation order).
    pub rolled_back_nodes: Vec<ContractNodeId>,
    /// Any teardown errors encountered while rolling back previously activated nodes.
    pub rollback_errors: Vec<(ContractNodeId, NodeContractError)>,
}

/// Coordinates deterministic multi-node whole-world activation before any node
/// is permitted to step.
pub struct WorldActivationBarrier {
    world_id: Id,
    barrier_epoch: U64,
    state: BarrierState,
    nodes: BTreeMap<ContractNodeId, Box<dyn SimulationNode>>,
    formal_sink: Option<Arc<dyn FormalEventSink>>,
}

impl WorldActivationBarrier {
    /// Creates a new pending activation barrier for `world_id` at `barrier_epoch`.
    #[must_use]
    pub fn new(world_id: Id, barrier_epoch: U64) -> Self {
        Self {
            world_id,
            barrier_epoch,
            state: BarrierState::Pending,
            nodes: BTreeMap::new(),
            formal_sink: None,
        }
    }

    /// Attaches an observational [`FormalEventSink`] to this barrier.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.formal_sink = Some(sink);
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`] attached to
    /// this barrier.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.formal_sink = sink;
    }

    /// Returns the world identifier bound to this barrier.
    #[must_use]
    pub const fn world_id(&self) -> &Id {
        &self.world_id
    }

    /// Returns the barrier epoch.
    #[must_use]
    pub const fn barrier_epoch(&self) -> U64 {
        self.barrier_epoch
    }

    /// Returns the current [`BarrierState`].
    #[must_use]
    pub const fn state(&self) -> BarrierState {
        self.state
    }

    /// Registers one simulation node before activation begins.
    ///
    /// # Errors
    ///
    /// Rejects registration once activation has started or on duplicate `NodeId`.
    pub fn register_node(
        &mut self,
        node: Box<dyn SimulationNode>,
    ) -> Result<(), NodeContractError> {
        if self.state != BarrierState::Pending {
            return Err(NodeContractError::BarrierNotActive {
                reason: "cannot register nodes after barrier has left Pending state".to_owned(),
            });
        }
        let node_id = node.node_id().clone();
        if self.nodes.contains_key(&node_id) {
            return Err(NodeContractError::DuplicateNode { node_id });
        }
        let is_exact = node.capabilities().is_exact();
        self.nodes.insert(node_id.clone(), node);
        self.emit_barrier(|| FormalTraceEvent::BarrierNodeRegistered {
            world_id: self.world_id.as_str().to_owned(),
            barrier_epoch: self.barrier_epoch.get(),
            node_id: node_id.as_str().to_owned(),
            is_exact,
        });
        Ok(())
    }

    /// Summarizes the exact versus quantized node mix currently registered.
    #[must_use]
    pub fn timing_summary(&self) -> WorldTimingSummary {
        let mut exact_nodes = 0;
        let mut quantized_nodes = 0;
        for node in self.nodes.values() {
            if node.capabilities().is_exact() {
                exact_nodes += 1;
            } else {
                quantized_nodes += 1;
            }
        }
        WorldTimingSummary {
            exact_nodes,
            quantized_nodes,
        }
    }

    /// Activates every registered node in deterministic ascending `NodeId`
    /// order at `initial_position`.
    ///
    /// If any node fails activation, every previously activated node is shut
    /// down in reverse order and the barrier transitions fail-closed to
    /// [`BarrierState::RolledBack`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldActivationFailure`] when the world has no nodes, is not
    /// pending, or any node refuses activation.
    pub fn activate_all(
        &mut self,
        initial_position: Position,
    ) -> Result<WorldActivationReceipt, Box<WorldActivationFailure>> {
        if self.state != BarrierState::Pending {
            let sentinel = self
                .nodes
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| ContractNodeId::from_id(self.world_id.clone()));
            return Err(Box::new(WorldActivationFailure {
                failed_node: sentinel,
                cause: NodeContractError::BarrierNotActive {
                    reason: format!("barrier is in state {:?}, expected Pending", self.state),
                },
                rolled_back_nodes: Vec::new(),
                rollback_errors: Vec::new(),
            }));
        }

        if self.nodes.is_empty() {
            return Err(Box::new(WorldActivationFailure {
                failed_node: ContractNodeId::from_id(self.world_id.clone()),
                cause: NodeContractError::BarrierNotActive {
                    reason: "cannot activate an empty world with zero nodes".to_owned(),
                },
                rolled_back_nodes: Vec::new(),
                rollback_errors: Vec::new(),
            }));
        }

        let ordered_ids: Vec<ContractNodeId> = self.nodes.keys().cloned().collect();
        self.emit_barrier(|| FormalTraceEvent::BarrierActivationStarted {
            world_id: self.world_id.as_str().to_owned(),
            barrier_epoch: self.barrier_epoch.get(),
            time_ps: initial_position.time_ps.get(),
            node_order: ordered_ids
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        });

        let mut activated_order: Vec<ContractNodeId> = Vec::with_capacity(ordered_ids.len());
        let mut active_positions = BTreeMap::new();

        for node_id in ordered_ids {
            let outcome = {
                let Some(node) = self.nodes.get_mut(&node_id) else {
                    continue;
                };
                if let Err(err) = node
                    .capabilities()
                    .timing()
                    .verify_ceiling(initial_position.time_ps)
                {
                    Err(NodeContractError::TimingViolation {
                        node_id: node_id.clone(),
                        reason: err.to_string(),
                    })
                } else {
                    node.activate(&self.world_id, self.barrier_epoch, initial_position)
                }
            };

            match outcome {
                Ok(pos) => {
                    self.emit_barrier(|| FormalTraceEvent::BarrierNodeActivated {
                        node_id: node_id.as_str().to_owned(),
                        time_ps: pos.time_ps.get(),
                    });
                    activated_order.push(node_id.clone());
                    active_positions.insert(node_id, pos);
                }
                Err(cause) => {
                    self.emit_barrier(|| FormalTraceEvent::BarrierNodeActivationFailed {
                        node_id: node_id.as_str().to_owned(),
                        reason: cause.to_string(),
                    });
                    let mut rolled_back_nodes = Vec::with_capacity(activated_order.len());
                    let mut rollback_errors = Vec::new();
                    for prev_id in activated_order.into_iter().rev() {
                        if let Some(prev_node) = self.nodes.get_mut(&prev_id) {
                            if let Err(err) = prev_node.shutdown() {
                                rollback_errors.push((prev_id.clone(), err));
                            }
                            rolled_back_nodes.push(prev_id);
                        }
                    }
                    self.state = BarrierState::RolledBack;
                    self.emit_barrier(|| FormalTraceEvent::BarrierRollbackCompleted {
                        rolled_back_nodes: rolled_back_nodes
                            .iter()
                            .map(|id| id.as_str().to_owned())
                            .collect(),
                        error_count: rollback_errors.len(),
                    });
                    return Err(Box::new(WorldActivationFailure {
                        failed_node: node_id,
                        cause,
                        rolled_back_nodes,
                        rollback_errors,
                    }));
                }
            }
        }

        self.state = BarrierState::Active;
        self.emit_barrier(|| FormalTraceEvent::BarrierActivated {
            world_id: self.world_id.as_str().to_owned(),
            barrier_epoch: self.barrier_epoch.get(),
            node_count: active_positions.len(),
        });
        Ok(WorldActivationReceipt {
            world_id: self.world_id.clone(),
            barrier_epoch: self.barrier_epoch,
            timing_summary: self.timing_summary(),
            active_positions,
        })
    }

    /// Advances one node to `target_ceiling` after verifying the barrier is
    /// active and checking timing alignment for quantized nodes.
    ///
    /// # Errors
    ///
    /// Fails closed if the barrier is not [`BarrierState::Active`], `node_id`
    /// is unknown, or `target_ceiling` violates the node's timing model.
    pub fn step_node(
        &mut self,
        node_id: &ContractNodeId,
        target_ceiling: Position,
    ) -> Result<NodeStepOutcome, NodeContractError> {
        self.require_active()?;
        let outcome = {
            let node = self.node_mut(node_id)?;
            node.capabilities()
                .timing()
                .verify_ceiling(target_ceiling.time_ps)
                .map_err(|err| NodeContractError::TimingViolation {
                    node_id: node_id.clone(),
                    reason: err.to_string(),
                })?;
            node.step_to(target_ceiling)?
        };
        self.emit_barrier(|| FormalTraceEvent::BarrierNodeStepped {
            node_id: node_id.as_str().to_owned(),
            ceiling_ps: target_ceiling.time_ps.get(),
            reached_ps: outcome.reached.time_ps.get(),
        });
        Ok(outcome)
    }

    /// Pauses one node in an active world.
    ///
    /// # Errors
    ///
    /// Fails closed if the barrier is not active or pausing fails.
    pub fn pause_node(&mut self, node_id: &ContractNodeId) -> Result<Position, NodeContractError> {
        self.require_active()?;
        let position = self.node_mut(node_id)?.pause()?;
        self.emit_barrier(|| FormalTraceEvent::BarrierNodePaused {
            node_id: node_id.as_str().to_owned(),
        });
        Ok(position)
    }

    /// Captures a checkpoint for one node in an active world.
    ///
    /// # Errors
    ///
    /// Fails closed if the barrier is not active or capture fails.
    pub fn capture_node_checkpoint(
        &mut self,
        node_id: &ContractNodeId,
        checkpoint_id: &Id,
    ) -> Result<NodeCheckpoint, NodeContractError> {
        self.require_active()?;
        let checkpoint = self.node_mut(node_id)?.capture_checkpoint(checkpoint_id)?;
        self.emit_barrier(|| FormalTraceEvent::BarrierNodeCheckpointCaptured {
            node_id: node_id.as_str().to_owned(),
        });
        Ok(checkpoint)
    }

    /// Restores a checkpoint on one node in an active world.
    ///
    /// # Errors
    ///
    /// Fails closed if the barrier is not active or restore fails.
    pub fn restore_node_checkpoint(
        &mut self,
        checkpoint: &NodeCheckpoint,
    ) -> Result<Position, NodeContractError> {
        self.require_active()?;
        let position = self
            .node_mut(&checkpoint.node_id)?
            .restore_checkpoint(checkpoint)?;
        self.emit_barrier(|| FormalTraceEvent::BarrierNodeCheckpointRestored {
            node_id: checkpoint.node_id.as_str().to_owned(),
        });
        Ok(position)
    }

    /// Shuts down every node in reverse deterministic `NodeId` order.
    ///
    /// # Errors
    ///
    /// Returns the first teardown error encountered while still attempting to
    /// shut down every remaining node.
    pub fn shutdown_all(&mut self) -> Result<(), NodeContractError> {
        let ordered_ids: Vec<ContractNodeId> = self.nodes.keys().cloned().rev().collect();
        let mut shutdown_order = Vec::with_capacity(ordered_ids.len());
        let mut first_error = None;
        for node_id in ordered_ids {
            if let Some(node) = self.nodes.get_mut(&node_id) {
                if let Err(err) = node.shutdown()
                    && first_error.is_none()
                {
                    first_error = Some(err);
                }
                shutdown_order.push(node_id);
            }
        }
        self.state = BarrierState::ShutDown;
        self.emit_barrier(|| FormalTraceEvent::BarrierShutDown {
            shutdown_order: shutdown_order
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            had_error: first_error.is_some(),
        });
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn emit_barrier(&self, make: impl FnOnce() -> FormalTraceEvent) {
        let Some(sink) = &self.formal_sink else {
            return;
        };
        if !sink.channel_mask().contains(TraceChannel::BARRIER) {
            return;
        }
        let event = make();
        let _ = catch_unwind(AssertUnwindSafe(|| sink.record(event)));
    }

    fn require_active(&self) -> Result<(), NodeContractError> {
        if self.state != BarrierState::Active {
            return Err(NodeContractError::BarrierNotActive {
                reason: format!("expected Active barrier, found {:?}", self.state),
            });
        }
        Ok(())
    }

    fn node_mut(
        &mut self,
        node_id: &ContractNodeId,
    ) -> Result<&mut Box<dyn SimulationNode>, NodeContractError> {
        self.nodes
            .get_mut(node_id)
            .ok_or_else(|| NodeContractError::UnknownNode {
                node_id: node_id.clone(),
            })
    }
}
