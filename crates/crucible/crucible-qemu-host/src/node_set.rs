//! Node-addressed production QEMU backend set.
//!
//! The authoritative scheduler advances one selected [`NodeId`] per quantum.
//! [`QemuNodeSet`] preserves that address at the backend boundary and routes
//! steps, inputs, preemptions, fingerprints, debugger requests, and shutdown to
//! the corresponding live [`QemuNode`].

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::thread;

use crucible_engine::formal_trace::{FormalEventSink, FormalSinkSlot};
use crucible_engine::{
    BackendEffect, BackendError, BackendNetworkOutput, BackendPhysicalStop, BackendRngEvidence,
    BackendSnapshot, FingerprintSample, Icount, NodeId, ObservableEvent, SimulationBackend,
    StepObservation, VirtualTime,
};
#[cfg(target_os = "linux")]
use crucible_engine::{ContentHash, EventLog};
use crucible_qemu_protocol::SelectionReply;
use crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord;
use crucible_qemu_protocol::selectable_catalog_plan::{
    SELECTABLE_NATIVE_HANDOFF_TICKS_PS, SelectablePlanPendingRequest,
};
use crucible_qemu_shmem::{
    DequeuedFaultResult, FaultCapabilityRowV1, FaultCommandHeaderV1, MAX_FRAME_DELIVERY_ATTEMPTS,
};

use crate::QemuVmSnapshot;
#[cfg(target_os = "linux")]
use crate::{
    QemuHotForkTemplateIdentity, QemuHotForkTemplatePreparer, QemuLaunchResourceRequirements,
    QemuProcessIdentity,
};
use crate::{QemuNode, QemuNodeError, QemuNodeIdleState};

#[cfg(target_os = "linux")]
#[path = "node_set/block_boundary.rs"]
mod block_boundary;
#[path = "node_set/campaign_marker_boundary.rs"]
mod campaign_marker_boundary;
#[path = "node_set/collection.rs"]
mod collection;
#[path = "node_set/concurrent.rs"]
mod concurrent;
#[cfg(target_os = "linux")]
#[path = "node_set/disk_seal.rs"]
mod disk_seal;
#[path = "node_set/fault_commands.rs"]
mod fault_commands;
#[path = "node_set/fault_events.rs"]
mod fault_events;
#[cfg(target_os = "linux")]
#[path = "node_set/hot_fork.rs"]
mod hot_fork;
#[path = "node_set/lifecycle.rs"]
mod lifecycle;
#[path = "node_set/simulation_backend.rs"]
mod simulation_backend;

#[cfg(target_os = "linux")]
pub use block_boundary::QemuNodeSetBlockBoundaryCheckpoint;
pub use concurrent::QemuHostParallelismEvidence;
#[cfg(target_os = "linux")]
pub use hot_fork::{QemuNodeSetPreparedHotForkSource, QemuNodeSetPreparedHotForkTemplate};

pub(crate) use campaign_marker_boundary::campaign_marker_parked_at;

/// A fully validated, no-fail terminal node-generation map update.
pub struct QemuNodeTerminalReplacementPlan {
    nodes: Vec<NodeId>,
    retired: Vec<(NodeId, QemuNode)>,
}

/// One node-qualified guest selectable request retained at a paused boundary.
///
/// The node identity is part of the delivery authority. A request drained from
/// one VM cannot be replayed into another VM even when both guests used the
/// same selectable identifier, sequence, and trap coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuNodeSelectablePendingRequest {
    node: NodeId,
    pending: SelectablePlanPendingRequest,
}

impl QemuNodeSelectablePendingRequest {
    /// Builds a node-qualified request for cross-crate transport tests.
    ///
    /// Production code obtains this token only from
    /// [`QemuNodeSet::drain_pending_selectable_requests`].
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn from_test_parts(node: NodeId, pending: SelectablePlanPendingRequest) -> Self {
        Self { node, pending }
    }

    /// Returns the exact scheduler node that owns the pending request.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Returns the process-neutral guest request and trap coordinate.
    #[must_use]
    pub const fn pending(&self) -> &SelectablePlanPendingRequest {
        &self.pending
    }
}

/// Maximum early-pause reissues for one scheduler-selected node step.
///
/// A backpressured FIFO head can create one exact pause per canonical QEMU RX
/// attempt. Use the public transport hard bound so a valid retained frame can
/// exhaust its own typed retry budget before this adapter reports a generic
/// progress failure.
const MAX_STEP_REISSUES: u32 = MAX_FRAME_DELIVERY_ATTEMPTS;

fn consumed_input_without_retiring(
    observation: &StepObservation,
    previous: VirtualTime,
    inbound_frames_consumed: usize,
) -> bool {
    observation.reached == previous
        && matches!(
            observation.outcome,
            crucible_engine::AdvanceOutcome::Paused { .. }
        )
        && inbound_frames_consumed > 0
}

fn stagnant_pause_boundary(
    observation: &StepObservation,
    previous: VirtualTime,
    final_state: Option<QemuNodeIdleState>,
) -> Option<(VirtualTime, Option<Icount>)> {
    (observation.reached == previous
        && matches!(
            observation.outcome,
            crucible_engine::AdvanceOutcome::Paused { .. }
        ))
    .then(|| {
        (
            observation.reached,
            final_state.and_then(|state| state.next_deadline),
        )
    })
}

/// A deterministic node-addressed collection of live QEMU backends.
pub struct QemuNodeSet {
    nodes: BTreeMap<NodeId, QemuNode>,
    permanently_closed: Vec<NodeId>,
    fault_time_offsets: BTreeMap<NodeId, i128>,
    fault_event_staging_budget: Option<QemuFaultEventStagingBudget>,
    pending_selectable_requests: BTreeMap<NodeId, SelectablePlanPendingRequest>,
    parked_campaign_markers: BTreeMap<NodeId, QemuParkedCampaignMarker>,
    retained_observable_events: Vec<ObservableEvent>,
    last_host_parallelism: Option<QemuHostParallelismEvidence>,
    formal_sink: FormalSinkSlot,
    guest_tape_storage_recording: bool,
}

/// One QEMU VMStop bound to a campaign marker and its exact retired count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QemuParkedCampaignMarker {
    /// The declared campaign boundary marker name.
    pub marker: String,
    /// Pre-instruction logical picosecond tick recorded by the white-box callback.
    pub marker_icount: Icount,
    /// Post-instruction raw retired count paired with QEMU's native VMStop.
    pub physical_raw_icount: Icount,
    /// Scheduler-visible logical tick published with QEMU's native VMStop.
    pub physical_icount: Icount,
}

/// Raw and logical coordinates joined at one campaign-marker VMStop boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QemuCampaignMarkerBoundaryDiagnostic {
    /// Node that emitted the campaign marker.
    pub node: NodeId,
    /// Campaign marker name decoded from the guest event.
    pub marker: String,
    /// Raw retired count immediately before the marker instruction.
    pub pre_raw: u64,
    /// Raw retired count immediately after the marker instruction.
    pub post_raw: u64,
    /// Logical tick observed after the marker instruction.
    pub observed_tick: u64,
    /// Picosecond bias applied after scaling the raw count.
    pub logical_offset_picoseconds: u64,
    /// Raw coordinate carried by the marker event.
    pub marker_event_raw: u64,
    /// Raw retired count paired with the physical VMStop publication.
    pub physical_stop_raw: u64,
    /// Scheduler-visible logical tick of the physical VMStop.
    pub physical_stop_tick: u64,
}

impl std::fmt::Display for QemuCampaignMarkerBoundaryDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "CRUCIBLE-QEMU-CAMPAIGN-MARKER-BOUNDARY-V2 node={} marker={} pre_raw={} post_raw={} observed_tick={} logical_offset_picoseconds={} marker_event_raw={} physical_stop_raw={} physical_stop_tick={}",
            self.node.name,
            self.marker,
            self.pre_raw,
            self.post_raw,
            self.observed_tick,
            self.logical_offset_picoseconds,
            self.marker_event_raw,
            self.physical_stop_raw,
            self.physical_stop_tick,
        )
    }
}

impl QemuCampaignMarkerBoundaryDiagnostic {
    /// Returns whether the marker and stopped slot prove one exact instruction boundary.
    #[must_use]
    pub const fn proves_exact_stop(&self) -> bool {
        self.post_raw == self.physical_stop_raw && self.observed_tick == self.physical_stop_tick
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QemuFaultEventStagingBudget {
    maximum_event_records: usize,
    configured_event_records: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingSelectableRetention {
    Absent,
    AlreadyRetained,
    NewlyRetained { boundary_tick_ps: u64 },
}

impl QemuNodeSet {
    /// Attaches a zero-perturbation formal-trace observer sink to every live
    /// node in this set and to any node inserted subsequently.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the formal-trace observer sink attached to every live
    /// node in this set.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.formal_sink.set(sink);
        for (node_id, backend) in &mut self.nodes {
            backend.set_formal_sink(&node_id.name, self.formal_sink.cloned_sink());
        }
    }

    /// Enables or disables zero-overhead guest-tape storage-operation capture
    /// on every live node in this set and on any node inserted or replaced
    /// subsequently.
    pub fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
        self.guest_tape_storage_recording = enabled;
        for backend in self.nodes.values_mut() {
            backend.set_guest_tape_storage_recording(enabled);
        }
    }

    /// Inserts a live node under its scheduler identity.
    ///
    /// Returns the prior node when `node` was already present.
    pub fn insert(&mut self, node: NodeId, mut backend: QemuNode) -> Option<QemuNode> {
        self.permanently_closed.retain(|closed| closed != &node);
        self.parked_campaign_markers.remove(&node);
        backend.set_formal_sink(&node.name, self.formal_sink.cloned_sink());
        backend.set_guest_tape_storage_recording(self.guest_tape_storage_recording);
        self.nodes.insert(node, backend)
    }

    /// Removes and returns one live node without shutting it down.
    ///
    /// This is used only when a replay lifecycle transfers an oracle-validated
    /// node into the authoritative lifecycle at the same configuration.
    pub fn take(&mut self, node: &NodeId) -> Option<QemuNode> {
        self.parked_campaign_markers.remove(node);
        self.nodes.remove(node)
    }

    /// Reads the exact native stop retained for one campaign boundary marker.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or its live physical
    /// count has changed since the VMStop proof was retained.
    pub fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<QemuParkedCampaignMarker>, BackendError> {
        let Some(parked) = self.parked_campaign_markers.get(node).cloned() else {
            self.node_mut(node)?;
            return Ok(None);
        };
        let current = self.node_mut(node)?.current_icount()?;
        if current != parked.physical_icount {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` moved from parked campaign boundary {} to {}",
                    node.name, parked.physical_icount.retired, current.retired,
                ),
            });
        }
        Ok(Some(parked))
    }

    /// Releases one marker park after the campaign commits its atomic choice.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent, the marker differs,
    /// or its physical retired count changed while parked.
    pub fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
    ) -> Result<(), BackendError> {
        let parked = self
            .parked_campaign_marker(node)?
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU node `{}` has no parked campaign marker", node.name),
            })?;
        if parked.marker != marker {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` parked at `{}` rather than `{marker}`",
                    node.name, parked.marker,
                ),
            });
        }
        self.node_mut(node)?
            .clamp_queued_inbound_delivery_icounts(parked.physical_icount)
            .map_err(BackendError::from)?;
        self.node_mut(node)?
            .arm_campaign_marker_resume()
            .map_err(BackendError::from)?;
        self.parked_campaign_markers.remove(node);
        Ok(())
    }

    /// Returns whether the selected QEMU runtime is currently live.
    #[must_use]
    pub fn contains(&self, node: &NodeId) -> bool {
        self.nodes.contains_key(node)
    }

    /// Returns whether `node` is already parked at a native VMStop boundary
    /// (pending guest-selectable request or parked campaign marker).
    #[must_use]
    pub fn node_is_parked_at_native_stop(&self, node: &NodeId) -> bool {
        self.pending_selectable_requests.contains_key(node)
            || self.parked_campaign_markers.contains_key(node)
    }

    /// Clamps inbound frame delivery timestamps for a parked campaign-marker VM
    /// to its frozen physical coordinate so post-release counter rebasing cannot
    /// produce out-of-order entries in the inbound SPSC ring.
    pub(super) fn delivery_time_for_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        at: VirtualTime,
    ) -> Result<VirtualTime, BackendError> {
        if let Some(parked) = self.parked_campaign_marker(node)? {
            return Ok(VirtualTime {
                ticks: at.ticks.min(parked.physical_icount.retired),
            });
        }
        Ok(at)
    }

    /// Releases every reaped node after its enclosing lifecycle has shut down.
    ///
    /// This drops modeled channels and non-owning process-control loans only
    /// after every installed process reports terminal reap. Generation leases
    /// and source-parent reconciliation remain owned by the enclosing
    /// lifecycle.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] without releasing any node when a process has
    /// not reached terminal reap.
    pub fn release_reaped_nodes(&mut self) -> Result<(), BackendError> {
        if let Some((node, _backend)) = self
            .nodes
            .iter()
            .find(|(_node, backend)| !backend.child_reaped())
        {
            return Err(BackendError::Rejected {
                message: format!(
                    "cannot release modeled node `{}` before terminal reap",
                    node.name
                ),
            });
        }

        self.nodes.clear();
        Ok(())
    }

    /// Drains every node's selectable request at the current paused boundary.
    ///
    /// Results follow canonical [`NodeId`] order. Each node may own at most one
    /// pending request, matching the plugin catalog state machine.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when a node's shared-memory transport is
    /// malformed or reports more than one pending request.
    pub fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, BackendError> {
        let nodes = self.nodes.keys().cloned().collect::<Vec<_>>();
        for node in nodes {
            self.retain_pending_selectable_request(&node)?;
        }
        let mut drained = Vec::new();
        drained
            .try_reserve_exact(self.pending_selectable_requests.len())
            .map_err(|_| BackendError::Rejected {
                message: String::from("QEMU selectable request storage is exhausted"),
            })?;
        for (node, pending) in &self.pending_selectable_requests {
            drained.push(QemuNodeSelectablePendingRequest {
                node: node.clone(),
                pending: pending.clone(),
            });
        }
        Ok(drained)
    }

    /// Mirrors one node's paused selectable request into set-owned state.
    fn retain_pending_selectable_request(
        &mut self,
        node: &NodeId,
    ) -> Result<PendingSelectableRetention, BackendError> {
        if self.pending_selectable_requests.contains_key(node) {
            return Ok(PendingSelectableRetention::AlreadyRetained);
        }

        let pending = self
            .node_mut(node)?
            .drain_pending_selectable_requests()
            .map_err(BackendError::from)?;
        if pending.len() > 1 {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` reported {} pending selectable requests",
                    node.name,
                    pending.len()
                ),
            });
        }
        let Some(pending) = pending.into_iter().next() else {
            return Ok(PendingSelectableRetention::Absent);
        };

        let boundary_tick_ps = pending
            .trap_tick_ps()
            .checked_add(SELECTABLE_NATIVE_HANDOFF_TICKS_PS)
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` selectable trap tick {} cannot represent its physical pause boundary",
                    node.name,
                    pending.trap_tick_ps(),
                ),
            })?;
        self.pending_selectable_requests
            .insert(node.clone(), pending);
        Ok(PendingSelectableRetention::NewlyRetained { boundary_tick_ps })
    }

    fn retain_campaign_marker_if_paused(
        &mut self,
        node: &NodeId,
        physical_icount: Icount,
    ) -> Result<bool, BackendError> {
        let backend = self.node_mut(node)?;
        let calibration = backend.logical_time_calibration()?;
        let events = backend.drain_observable_events()?;
        let matched = campaign_marker_parked_at(node, physical_icount, calibration, &events)?;
        self.retained_observable_events.extend(events);
        if let Some(parked) = matched {
            self.node_mut(node)?
                .clamp_queued_inbound_delivery_icounts(parked.physical_icount)
                .map_err(BackendError::from)?;
            self.parked_campaign_markers.insert(node.clone(), parked);
            return Ok(true);
        }
        Ok(false)
    }

    /// Enqueues a reply for the exact node-qualified pending request.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or permanently closed,
    /// or when its shared-memory transport rejects the request/reply binding.
    pub fn enqueue_selectable_reply(
        &mut self,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<(), BackendError> {
        let retained = self
            .pending_selectable_requests
            .get(pending.node())
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` has no retained selectable request",
                    pending.node().name
                ),
            })?;
        if retained != pending.pending() {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` selectable request differs from the retained token",
                    pending.node().name
                ),
            });
        }
        self.node_mut(pending.node())?
            .enqueue_selectable_reply(pending.pending(), reply)
            .map_err(BackendError::from)?;
        self.pending_selectable_requests.remove(pending.node());
        Ok(())
    }

    /// Copies every live node's exact host-mirrored selectable catalog plan.
    #[must_use]
    pub fn selectable_catalog_plans(
        &self,
    ) -> BTreeMap<NodeId, crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>
    {
        self.nodes
            .iter()
            .filter_map(|(node, backend)| {
                backend
                    .selectable_catalog_plan()
                    .filter(|plan| !plan.declarations().is_empty())
                    .map(|plan| (node.clone(), plan))
            })
            .collect()
    }

    /// Reports whether one node has no selectable reply awaiting consumption.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent.
    pub fn selectable_reply_is_checkpoint_quiescent(
        &self,
        node: &NodeId,
    ) -> Result<bool, BackendError> {
        Ok(self
            .nodes
            .get(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU backend set has no live node `{}`", node.name),
            })?
            .selectable_reply_is_checkpoint_quiescent())
    }

    /// Captures one live node's complete host-I/O state for a world inventory.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent, device I/O is active, or
    /// an attached device or shared-memory ring cannot be snapshotted exactly.
    #[cfg(target_os = "linux")]
    pub fn checkpoint_host_io_projection(
        &mut self,
        node: &NodeId,
        scheduler_binding: ContentHash,
    ) -> Result<crate::QemuHostIoCheckpoint, BackendError> {
        self.node_mut(node)?
            .checkpoint_host_io_projection(scheduler_binding)
            .map_err(BackendError::from)
    }

    /// Returns one node's authoritative live block-device handle.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when `node` is absent or has no block device.
    #[cfg(target_os = "linux")]
    pub fn shared_block_device(
        &self,
        node: &NodeId,
    ) -> Result<crate::QemuSharedBlockDevice, BackendError> {
        self.nodes
            .get(node)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU backend set has no live node `{}`", node.name),
            })?
            .shared_block_device()
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU node `{}` has no live block device", node.name),
            })
    }
}

#[cfg(test)]
#[path = "node_set/tests.rs"]
mod tests;
