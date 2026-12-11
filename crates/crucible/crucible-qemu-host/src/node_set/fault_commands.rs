//! Fault-command, capability, lifecycle, and sequence routing for [`QemuNodeSet`].

use super::*;

impl QemuNodeSet {
    /// Installs the production block-fault coordinator for one live node.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent or its host-I/O runtime
    /// does not own an uncoordinated live block device.
    #[cfg(target_os = "linux")]
    pub fn install_block_fault_coordinator(
        &mut self,
        node: &NodeId,
        coordinator: Box<dyn crate::QemuBlockFaultCoordinator>,
    ) -> Result<(), BackendError> {
        self.nodes
            .get_mut(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU backend set has no live node `{}` for block coordination",
                    node.name
                ),
            })?
            .install_block_fault_coordinator(coordinator)
            .map_err(BackendError::from)
    }

    /// Installs the production 9p-fault coordinator for one live node.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent or its host-I/O runtime
    /// does not own an uncoordinated live 9p device.
    #[cfg(target_os = "linux")]
    pub fn install_ninep_fault_coordinator(
        &mut self,
        node: &NodeId,
        coordinator: Box<dyn crate::QemuNinepFaultCoordinator>,
    ) -> Result<(), BackendError> {
        self.nodes
            .get_mut(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU backend set has no live node `{}` for 9p coordination",
                    node.name
                ),
            })?
            .install_ninep_fault_coordinator(coordinator)
            .map_err(BackendError::from)
    }

    /// Returns the exact QEMU fault capabilities admitted for `node`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is not live in this set.
    pub fn fault_capabilities(
        &self,
        node: &NodeId,
    ) -> Result<&[FaultCapabilityRowV1], BackendError> {
        if self.permanently_closed.contains(node) {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` is permanently failed and cannot accept faults",
                    node.name
                ),
            });
        }
        self.nodes
            .get(node)
            .map(QemuNode::fault_capabilities)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU backend set has no node `{}`", node.name),
            })
    }

    /// Reports whether one live node's launch manifest admits a guest ready marker.
    #[must_use]
    pub fn admits_ready_marker(
        &self,
        node: &crucible_engine::model::FaultObjectId,
        marker: &crucible_engine::model::FaultObjectId,
    ) -> bool {
        self.nodes
            .iter()
            .find(|(id, _node)| id.name == node.as_str())
            .is_some_and(|(_id, node)| node.ready_markers().contains(marker))
    }

    /// Derives the node capability manifest common to every live QEMU process.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when a capability identifier is invalid. An
    /// empty node set advertises no executable node effects.
    pub fn fault_capability_manifest(
        &self,
    ) -> Result<crucible_engine::model::FaultCapabilityManifest, BackendError> {
        use crucible_engine::model::{FaultCapabilityId, FaultCapabilityManifest, FaultObjectId};
        let mut common = self
            .nodes
            .values()
            .next()
            .map(|node| {
                node.fault_capabilities()
                    .iter()
                    .map(|row| row.command_kind)
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        for node in self.nodes.values().skip(1) {
            let supported = node
                .fault_capabilities()
                .iter()
                .map(|row| row.command_kind)
                .collect::<std::collections::BTreeSet<_>>();
            common.retain(|kind| supported.contains(kind));
        }
        let implementations = crate::fault_implementation::node_effect_implementation_registry()
            .map_err(|error| BackendError::Rejected {
                message: format!("invalid compiled node fault implementation registry: {error}"),
            })?;
        let capabilities = common
            .into_iter()
            .filter_map(crate::fault_implementation::effect_kind_for_command)
            .map(|effect| {
                implementations
                    .require_implemented(effect)
                    .map(|contract| contract.effect.descriptor().capability)
                    .map_err(|error| BackendError::Rejected {
                        message: format!(
                            "live QEMU advertised an unimplemented fault command: {error}"
                        ),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(FaultCapabilityId::parse)
            .collect::<Result<std::collections::BTreeSet<_>, _>>()
            .map_err(|error| BackendError::Rejected {
                message: error.to_string(),
            })?;
        let backend =
            FaultObjectId::parse("node-qemu").map_err(|error| BackendError::Rejected {
                message: error.to_string(),
            })?;
        Ok(FaultCapabilityManifest {
            backend,
            capabilities,
            bounds: BTreeMap::new(),
        })
    }

    /// Publishes one authenticated QEMU fault command for `node`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or its mapped command
    /// transport rejects the command.
    pub fn enqueue_fault_command(
        &mut self,
        node: &NodeId,
        header: FaultCommandHeaderV1,
        payload: &[u8],
    ) -> Result<(), BackendError> {
        self.node_mut(node)?
            .enqueue_fault_command(header, payload)
            .map_err(|source| BackendError::Rejected {
                message: source.to_string(),
            })
    }

    /// Removes one completed QEMU fault result for `node`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or its mapped result
    /// transport is corrupt.
    pub fn dequeue_fault_result(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<DequeuedFaultResult>, BackendError> {
        self.node_mut(node)?
            .dequeue_fault_result()
            .map_err(|source| BackendError::Rejected {
                message: source.to_string(),
            })
    }

    /// Drains every authenticated QEMU rule event grouped by scheduler node.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when any node transport or sequence is invalid.
    pub(crate) fn visit_fault_event_nodes<E>(
        &mut self,
        mut visit: impl FnMut(&NodeId, &mut QemuNode) -> Result<(), E>,
    ) -> Result<(), E> {
        for (node, backend) in &mut self.nodes {
            visit(node, backend)?;
        }
        Ok(())
    }

    /// Verifies and reaps one child after authenticated terminal lifecycle evidence.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent, does not terminate by
    /// the bounded supervision deadline, or returns a status other than the
    /// transition-specific `expected_exit_code`.
    pub fn await_intended_lifecycle_exit(
        &mut self,
        node: &NodeId,
        expected_exit_code: i32,
        action: crucible_engine::ContentHash,
    ) -> Result<i32, BackendError> {
        self.node_mut(node)?
            .await_intended_lifecycle_exit(expected_exit_code, action)
            .map_err(BackendError::from)
    }

    /// Returns the operating-system process identifier for one QEMU node.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent or permanently closed.
    pub fn process_id(&self, node: &NodeId) -> Result<u32, BackendError> {
        if self.permanently_closed.contains(node) {
            return Err(BackendError::Rejected {
                message: format!("QEMU node `{}` is permanently closed", node.name),
            });
        }
        self.nodes
            .get(node)
            .map(QemuNode::process_id)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("unknown QEMU node `{}`", node.name),
            })
    }

    /// Returns the complete Linux process identity for one QEMU node.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent, permanently closed, or
    /// its `/proc` identity cannot be captured.
    #[cfg(target_os = "linux")]
    pub fn process_identity(&self, node: &NodeId) -> Result<QemuProcessIdentity, BackendError> {
        if self.permanently_closed.contains(node) {
            return Err(BackendError::Rejected {
                message: format!("QEMU node `{}` is permanently closed", node.name),
            });
        }
        self.nodes
            .get(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("unknown QEMU node `{}`", node.name),
            })?
            .process_identity()
            .map_err(BackendError::from)
    }

    /// Reports whether one live node has no device coroutine crossing its boundary.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is unknown or its shared device-I/O
    /// state cannot be inspected consistently.
    pub fn checkpoint_device_io_is_quiescent(
        &mut self,
        node: &NodeId,
    ) -> Result<bool, BackendError> {
        Ok(self.node_mut(node)?.checkpoint_device_io_is_quiescent()?)
    }

    /// Completes one authenticated terminal lifecycle decision over QMP.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent or QEMU cannot
    /// acknowledge the completion command.
    pub fn complete_terminal_lifecycle_exit(
        &mut self,
        node: &NodeId,
        action: crucible_engine::ContentHash,
        evidence: crucible_engine::ContentHash,
        process_generation: u64,
    ) -> Result<(), BackendError> {
        self.node_mut(node)?
            .complete_terminal_lifecycle_exit(action, evidence, process_generation)
            .map_err(BackendError::from)
    }

    pub(crate) fn apply_fault_command_at_current_boundary_with_limits(
        &mut self,
        node: &NodeId,
        header: FaultCommandHeaderV1,
        payload: &[u8],
        result_buffer: Vec<u8>,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuNodeError> {
        self.node_mut_for_fault_command(node)?
            .apply_fault_command_at_current_boundary_with_limits(
                header,
                payload,
                result_buffer,
                maximum_event_records,
            )
    }

    pub(crate) fn apply_fault_preparation_at_current_boundary(
        &mut self,
        node: &NodeId,
        header: FaultCommandHeaderV1,
        payload: &[u8],
        maximum_payload_bytes: usize,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuNodeError> {
        self.node_mut_for_fault_command(node)?
            .apply_fault_preparation_at_current_boundary(
                header,
                payload,
                maximum_payload_bytes,
                maximum_event_records,
            )
    }

    /// Records the signed physical-minus-virtual tick offset for `node` so
    /// scheduler virtual-time fault coordinates translate to QEMU physical
    /// icount ticks across ready-point offsets and powered-off intervals.
    pub fn set_node_fault_time_offset(&mut self, node: NodeId, offset_ticks: i128) {
        if offset_ticks == 0 {
            self.fault_time_offsets.remove(&node);
        } else {
            self.fault_time_offsets.insert(node, offset_ticks);
        }
    }

    /// Translates a scheduler virtual-time fault coordinate into `node`'s
    /// QEMU physical icount coordinate using its registered signed offset.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the translated tick is outside `u64`.
    pub(crate) fn fault_command_target_tick(
        &self,
        node: &NodeId,
        scheduler_virtual_ticks: u64,
    ) -> Result<u64, BackendError> {
        let offset = self.fault_time_offsets.get(node).copied().unwrap_or(0);
        i128::from(scheduler_virtual_ticks)
            .checked_add(offset)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` fault coordinate {} + offset {} is out of u64 range",
                    node.name, scheduler_virtual_ticks, offset
                ),
            })
    }

    /// Reads one live node's logical fault-command tick and authenticated idle
    /// wake deadline, when the node is parked idle at that exact coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent, permanently closed,
    /// or its shared-memory hot path cannot be read.
    pub(crate) fn fault_command_tick_and_idle_deadline(
        &mut self,
        node: &NodeId,
    ) -> Result<(u64, Option<u64>), BackendError> {
        let backend = self.node_mut(node)?;
        let current = backend
            .current_icount()
            .map(|current| current.retired)
            .map_err(BackendError::from)?;
        let idle_deadline = backend
            .last_step_final_state()
            .filter(|state| state.current_icount.retired == current)
            .and_then(|state| state.next_deadline)
            .map(|deadline| deadline.retired);
        Ok((current, idle_deadline))
    }

    /// Reserves one strictly increasing fault-command sequence for `node`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or its sequence space
    /// is exhausted.
    pub fn reserve_fault_command_sequence(&mut self, node: &NodeId) -> Result<u64, BackendError> {
        self.node_mut(node)?
            .reserve_fault_command_sequence()
            .map_err(BackendError::from)
    }

    /// Iterates next fault-command sequences without building an intermediate map.
    pub(crate) fn fault_command_sequence_entries(
        &self,
    ) -> impl ExactSizeIterator<Item = (&NodeId, u64)> {
        self.nodes
            .iter()
            .map(|(node, backend)| (node, backend.next_fault_command_sequence()))
    }

    /// Iterates next required fault-event sequences without an intermediate map.
    pub(crate) fn fault_event_sequence_entries(
        &self,
    ) -> impl ExactSizeIterator<Item = (&NodeId, u64)> {
        self.nodes
            .iter()
            .map(|(node, backend)| (node, backend.next_fault_event_sequence()))
    }

    /// Returns one node's next required fault-event sequence.
    pub(crate) fn fault_event_sequence(&self, node: &NodeId) -> Option<u64> {
        self.nodes
            .get(node)
            .map(QemuNode::next_fault_event_sequence)
    }

    /// Atomically restores canonically ordered command and event continuations.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] without mutation when either node membership
    /// differs or any sequence is invalid for its shared-memory ABI.
    pub(crate) fn restore_ordered_fault_sequences(
        &mut self,
        command_sequences: &[(NodeId, u64)],
        event_sequences: &[(NodeId, u64)],
    ) -> Result<(), BackendError> {
        if self
            .nodes
            .keys()
            .ne(command_sequences.iter().map(|(node, _sequence)| node))
            || self
                .nodes
                .keys()
                .ne(event_sequences.iter().map(|(node, _sequence)| node))
        {
            return Err(BackendError::Rejected {
                message: String::from(
                    "QEMU fault-sequence checkpoint node membership differs from live nodes",
                ),
            });
        }
        for (node, sequence) in command_sequences {
            self.nodes
                .get(node)
                .ok_or_else(|| BackendError::Rejected {
                    message: format!("QEMU fault checkpoint names unknown node `{}`", node.name),
                })?
                .validate_fault_command_sequence_restore(*sequence)
                .map_err(BackendError::from)?;
        }
        for (node, sequence) in event_sequences {
            self.nodes
                .get(node)
                .ok_or_else(|| BackendError::Rejected {
                    message: format!("QEMU fault checkpoint names unknown node `{}`", node.name),
                })?
                .validate_fault_event_sequence_restore(*sequence)
                .map_err(BackendError::from)?;
        }

        for (((_node, backend), (_command_node, command)), (_event_node, event)) in self
            .nodes
            .iter_mut()
            .zip(command_sequences)
            .zip(event_sequences)
        {
            backend
                .restore_fault_command_sequence(*command)
                .map_err(BackendError::from)?;
            backend
                .restore_fault_event_sequence(*event)
                .map_err(BackendError::from)?;
        }
        Ok(())
    }

    pub(super) fn node_mut(&mut self, node: &NodeId) -> Result<&mut QemuNode, BackendError> {
        if self.permanently_closed.contains(node) {
            return Err(BackendError::Rejected {
                message: format!("QEMU node `{}` is permanently failed", node.name),
            });
        }
        self.nodes
            .get_mut(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU backend set has no node `{}`", node.name),
            })
    }

    pub(super) fn node_mut_for_fault_command(
        &mut self,
        node: &NodeId,
    ) -> Result<&mut QemuNode, QemuNodeError> {
        if self.permanently_closed.contains(node) {
            return Err(QemuNodeError::fault_command(format!(
                "QEMU node `{}` is permanently failed",
                node.name
            )));
        }
        self.nodes
            .get_mut(node)
            .ok_or_else(|| QemuNodeError::fault_command(format!("node {node:?} is absent")))
    }
}
