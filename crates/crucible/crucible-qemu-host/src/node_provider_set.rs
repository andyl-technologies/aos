//! Multi-node [`QemuNodeSet`] adapter for the CNP/1 node contract.

use std::collections::BTreeMap;

use crucible_engine::node_contract::{NodeContractError, NodeStepOutcome};
use crucible_engine::{NodeId as EngineNodeId, SimulationBackend, VirtualTime};
use crucible_node_format::{NodeDescriptor, NodeId as ContractNodeId, Position, Tick, U64};

use super::{backend_err, build_qemu_descriptor, map_stop_reason};
use crate::QemuNodeSet;

/// Multi-node adapter exposing a live [`QemuNodeSet`] through CNP/1 descriptors.
pub struct QemuNodeSetProvider {
    nodes: QemuNodeSet,
    descriptors: BTreeMap<ContractNodeId, (EngineNodeId, NodeDescriptor)>,
}

impl QemuNodeSetProvider {
    /// Binds `nodes` and an explicit list of engine node IDs present in `nodes`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if any node is missing or has an invalid ID.
    pub fn new(
        nodes: QemuNodeSet,
        engine_nodes: Vec<EngineNodeId>,
        instruction_granularity_ps: u64,
    ) -> Result<Self, NodeContractError> {
        let mut descriptors = BTreeMap::new();
        for engine_id in engine_nodes {
            let cid = ContractNodeId::new(engine_id.name.clone()).map_err(|err| {
                let fallback = ContractNodeId::new("invalid-node")
                    .unwrap_or_else(|_| unreachable!("constant ASCII id is valid"));
                backend_err(
                    &fallback,
                    format!("invalid node name `{}`: {err}", engine_id.name),
                )
            })?;
            if !nodes.contains(&engine_id) {
                return Err(NodeContractError::UnknownNode { node_id: cid });
            }
            let desc = build_qemu_descriptor(cid.clone(), instruction_granularity_ps)?;
            descriptors.insert(cid, (engine_id, desc));
        }
        Ok(Self { nodes, descriptors })
    }

    /// Returns all node descriptors hosted by this set.
    #[must_use]
    pub fn node_descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.values().map(|(_, d)| d.clone()).collect()
    }

    /// Steps one node in the underlying [`QemuNodeSet`] to `target_ceiling`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeContractError`] if the node is unknown or stepping fails.
    pub fn step_node(
        &mut self,
        node_id: &ContractNodeId,
        target_ceiling: Position,
    ) -> Result<NodeStepOutcome, NodeContractError> {
        let Some((engine_id, _)) = self.descriptors.get(node_id) else {
            return Err(NodeContractError::UnknownNode {
                node_id: node_id.clone(),
            });
        };
        let eid = engine_id.clone();
        let before = self.nodes.node_now(&eid).map(|t| t.ticks).unwrap_or(0);
        let obs = self
            .nodes
            .step_node_to(
                &eid,
                VirtualTime {
                    ticks: target_ceiling.time_ps.get(),
                },
            )
            .map_err(|err| backend_err(node_id, err))?;
        Ok(NodeStepOutcome {
            reached: Position::new(
                Tick::new(obs.reached.ticks),
                target_ceiling.microstep,
                target_ceiling.phase,
            ),
            stop_reason: map_stop_reason(&obs),
            steps_executed: U64::new(obs.reached.ticks.saturating_sub(before)),
            state_hash: None,
        })
    }

    /// Shuts down every remaining [`crate::QemuNode`] held in the underlying set.
    ///
    /// # Errors
    ///
    /// Returns the first teardown error encountered.
    pub fn shutdown_all(&mut self) -> Result<(), NodeContractError> {
        let mut first_err = None;
        for (cid, (eid, _)) in &self.descriptors {
            if let Some(mut node) = self.nodes.take(eid)
                && let Err(err) = node.shutdown_child()
                && first_err.is_none()
            {
                first_err = Some(backend_err(cid, err));
            }
        }
        first_err.map_or(Ok(()), Err)
    }
}
