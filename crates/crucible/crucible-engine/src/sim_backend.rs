//! QEMU plugin-side deterministic test double.

use std::collections::BTreeMap;

use crucible_determinism::StableHasher;
use crucible_qemu_protocol::{
    CONTROL_PROTOCOL_VERSION, ControlLifecycle, ControlLifecycleError, ControlLifecycleEvent,
    FrameDecodeError, HandshakeError, HostMsg, PluginHandshakeConfig, PluginMsg,
    SETUP_ACK_STATUS_READY, control_decode_host_msg, control_encode_plugin_msg,
    plugin_validate_handshake_ack,
};
use crucible_qemu_shmem::{
    ABI_VERSION, AdvanceCeiling, DEFAULT_QUEUE_CAPACITY, FrameDeliveryKey, FrameEntry,
    FrameEntryError, NodeSlotError, RegionAllocation, RegionAllocationAccessError, RegionConfig,
    RegionHeaderSnapshot, RegionLayout, RegionLayoutError, RegionSetupValidationError,
    authorize_advance_ceiling, validate_setup_region_header,
};
use thiserror::Error;

use crate::{
    AdvanceOutcome, Backend, BackendEffect, BackendError, BackendInput, BackendSnapshot,
    Checkpoint, CheckpointKind, ContentHash, ExecutionFingerprint, ExecutionHorizon,
    FingerprintSample, GdbAttachInfo, GdbListen, Icount, NodeId, SchedulerError, SchedulerNodeId,
    SchedulerSendAuthorizer, SchedulingNodeKind, SimulationBackend, StepObservation, VirtualTime,
};

mod host_schedule;
mod shmem;

pub use host_schedule::{SimDoubleHostScheduleEvent, sim_double_host_schedule_canonical_bytes};
use shmem::*;

use crate::{SimBackend, SimBackendState};

/// Configuration for an in-process QEMU plugin-side test double.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimDoubleConfig {
    /// Zero-based VM slot represented by the double.
    pub slot_index: u32,
    /// Number of logical VM slots in the shared-memory region.
    pub vm_node_count: u32,
    /// Capacity of every directed SPSC frame ring.
    pub queue_capacity: u32,
    /// Deterministic instruction-budget script.
    pub script: SimInstructionScript,
}

impl Default for SimDoubleConfig {
    fn default() -> Self {
        Self {
            slot_index: 0,
            vm_node_count: 1,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            script: SimInstructionScript::default(),
        }
    }
}

/// A deterministic instruction-budget program for [`SimDouble`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimInstructionScript {
    steps: Vec<SimInstructionStep>,
    next_step: usize,
}

impl SimInstructionScript {
    /// Builds a script from ordered steps.
    #[must_use]
    pub fn new(steps: Vec<SimInstructionStep>) -> Self {
        Self {
            steps,
            next_step: 0,
        }
    }

    /// Returns the ordered script steps.
    #[must_use]
    pub fn steps(&self) -> &[SimInstructionStep] {
        &self.steps
    }

    fn candidate(&self, current_icount: u64, horizon_icount: u64) -> SimInstructionStep {
        if self.steps.is_empty() {
            return SimInstructionStep {
                instruction_budget: horizon_icount.saturating_sub(current_icount),
                outbound_frames: Vec::new(),
            };
        }

        let step_index = self.next_step.min(self.steps.len().saturating_sub(1));
        self.steps[step_index].clone()
    }

    fn consume_candidate(&mut self) {
        if self.steps.is_empty() {
            return;
        }

        self.next_step = self.next_step.saturating_add(1);
    }
}

/// One deterministic instruction-budget step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimInstructionStep {
    /// Maximum retired instructions this step may consume.
    pub instruction_budget: u64,
    /// Frames the double posts after reaching this step's target icount.
    pub outbound_frames: Vec<SimOutboundFrame>,
}

impl SimInstructionStep {
    /// Builds one instruction-budget step with no outbound frames.
    #[must_use]
    pub fn budget(instruction_budget: u64) -> Self {
        Self {
            instruction_budget,
            outbound_frames: Vec::new(),
        }
    }
}

/// A scripted frame emitted by [`SimDouble`] after one instruction step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimOutboundFrame {
    /// Physical destination slot in the shared-memory region.
    pub dst_slot: u32,
    /// Consumer icount at which the frame is deliverable.
    pub delivery_icount: u64,
    /// Payload bytes carried by the real shared-memory [`FrameEntry`].
    pub payload: Vec<u8>,
}

/// A control protocol event observed by [`SimDouble`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimDoubleControlEvent {
    /// The host accepted the plugin hello.
    HelloAck {
        /// Negotiated control-protocol version.
        proto_version: u32,
        /// Negotiated shared-memory ABI version.
        abi_version: u32,
        /// Slot assigned by the host.
        slot_index: u32,
        /// Host-advertised node count.
        node_count: u32,
    },
    /// The host sent setup with a region length.
    Setup {
        /// Shared-memory byte length sent in the setup frame.
        region_len: u64,
    },
    /// The host sent a graceful quit request.
    Quit,
}

/// A frame delivered into [`SimDouble`] through the shared SPSC ring API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimDeliveredFrame {
    /// Source physical slot.
    pub src_slot: u32,
    /// Producer sequence number.
    pub sequence: u32,
    /// Consumer icount at which the frame became visible.
    pub delivery_icount: u64,
    /// Payload bytes copied from the shared-memory frame.
    pub payload: Vec<u8>,
}

/// An in-process QEMU plugin-side test double.
///
/// `SimDouble` is the Phase-1 stand-in for one real QEMU plugin endpoint. It
/// uses the real shared-memory layout types, SPSC queue implementation, and
/// control protocol codec; only the guest behavior generator is synthetic.
pub struct SimDouble {
    backend: SimBackend,
    shmem: SimDoubleShmem,
    script: SimInstructionScript,
    control_lifecycle: ControlLifecycle,
    slot_index: u32,
    next_outbound_sequence: u32,
    next_inbound_sequence_by_source: BTreeMap<u32, u32>,
    delivered_frames: Vec<SimDeliveredFrame>,
    control_events: Vec<SimDoubleControlEvent>,
    host_observable_schedule: Vec<SimDoubleHostScheduleEvent>,
    snapshots: BTreeMap<ContentHash, SimDoubleSnapshotState>,
}

#[derive(Clone)]
struct SimDoubleSnapshotState {
    backend: SimBackend,
    shmem: SimDoubleShmem,
    script: SimInstructionScript,
    control_lifecycle: ControlLifecycle,
    next_outbound_sequence: u32,
    next_inbound_sequence_by_source: BTreeMap<u32, u32>,
    delivered_frames: Vec<SimDeliveredFrame>,
    control_events: Vec<SimDoubleControlEvent>,
    host_observable_schedule: Vec<SimDoubleHostScheduleEvent>,
}

impl SimDouble {
    /// Builds a new in-process test double.
    ///
    /// # Errors
    ///
    /// Returns [`SimDoubleError`] when the requested shared-memory geometry is
    /// invalid or the requested slot is outside the VM node range.
    pub fn new(config: SimDoubleConfig) -> Result<Self, SimDoubleError> {
        if config.slot_index >= config.vm_node_count {
            return Err(SimDoubleError::SlotOutOfRange {
                slot_index: config.slot_index,
                vm_node_count: config.vm_node_count,
            });
        }
        let shmem = SimDoubleShmem::new(RegionConfig::new(
            config.vm_node_count,
            config.queue_capacity,
        ))?;
        let mut control_lifecycle = ControlLifecycle::new();
        control_lifecycle.observe(ControlLifecycleEvent::ConnectUnixStreamSocketPair)?;
        control_lifecycle.observe(ControlLifecycleEvent::PluginHello)?;
        Ok(Self {
            backend: SimBackend::new(),
            shmem,
            script: config.script,
            control_lifecycle,
            slot_index: config.slot_index,
            next_outbound_sequence: 0,
            next_inbound_sequence_by_source: BTreeMap::new(),
            delivered_frames: Vec::new(),
            control_events: Vec::new(),
            host_observable_schedule: Vec::new(),
            snapshots: BTreeMap::new(),
        })
    }

    /// Returns the backend state owned by the test double.
    #[must_use]
    pub fn backend_state(&self) -> &SimBackendState {
        self.backend.state()
    }

    /// Returns the shared-memory layout used by the double.
    #[must_use]
    pub fn shmem_layout(&self) -> RegionLayout {
        self.shmem.layout()
    }

    /// Returns the shared-memory region header snapshot.
    #[must_use]
    pub fn shmem_header_snapshot(&self) -> RegionHeaderSnapshot {
        self.shmem.header_snapshot()
    }

    /// Returns ordered control protocol events observed by the double.
    #[must_use]
    pub fn control_events(&self) -> &[SimDoubleControlEvent] {
        &self.control_events
    }

    /// Returns ordered frames delivered through the double's inbound rings.
    #[must_use]
    pub fn delivered_frames(&self) -> &[SimDeliveredFrame] {
        &self.delivered_frames
    }

    /// Returns the canonical host-observable schedule recorded by the double.
    #[must_use]
    pub fn host_observable_schedule(&self) -> &[SimDoubleHostScheduleEvent] {
        &self.host_observable_schedule
    }

    /// Encodes the plugin-side `Hello` frame with the real protocol codec.
    #[must_use]
    pub fn plugin_hello_frame(&self) -> Vec<u8> {
        control_encode_plugin_msg(&PluginMsg::Hello {
            proto_version: CONTROL_PROTOCOL_VERSION,
            abi_version: ABI_VERSION,
        })
    }

    /// Decodes and handles one host-to-plugin control frame.
    ///
    /// # Errors
    ///
    /// Returns [`SimDoubleError`] when the frame is malformed, carries
    /// incompatible versions or geometry, or requests an invalid slot.
    pub fn accept_host_control_frame(
        &mut self,
        frame: &[u8],
    ) -> Result<Option<Vec<u8>>, SimDoubleError> {
        let message = control_decode_host_msg(frame)?;
        match message {
            message @ HostMsg::HelloAck { .. } => {
                let negotiated = plugin_validate_handshake_ack(
                    message,
                    PluginHandshakeConfig {
                        proto_version: CONTROL_PROTOCOL_VERSION,
                        abi_version: ABI_VERSION,
                    },
                )?;
                if negotiated.slot_index != self.slot_index {
                    return Err(SimDoubleError::SlotMismatch {
                        expected: self.slot_index,
                        actual: negotiated.slot_index,
                    });
                }
                if negotiated.node_count != self.shmem.layout().node_count {
                    return Err(SimDoubleError::NodeCountMismatch {
                        expected: self.shmem.layout().node_count,
                        actual: negotiated.node_count,
                    });
                }
                self.control_lifecycle
                    .observe(ControlLifecycleEvent::HostHelloAck)?;
                self.control_events.push(SimDoubleControlEvent::HelloAck {
                    proto_version: negotiated.proto_version,
                    abi_version: negotiated.abi_version,
                    slot_index: negotiated.slot_index,
                    node_count: negotiated.node_count,
                });
                Ok(None)
            }
            HostMsg::Setup { region_len } => {
                self.control_lifecycle
                    .observe(ControlLifecycleEvent::HostSetup)?;
                validate_setup_region_header(self.shmem.header_snapshot(), region_len)?;
                self.control_events
                    .push(SimDoubleControlEvent::Setup { region_len });
                self.control_lifecycle
                    .observe(ControlLifecycleEvent::PluginSetupAck {
                        status: SETUP_ACK_STATUS_READY,
                    })?;
                self.control_lifecycle
                    .observe(ControlLifecycleEvent::RunViaSharedMemory)?;
                Ok(Some(control_encode_plugin_msg(&PluginMsg::SetupAck {
                    status: SETUP_ACK_STATUS_READY,
                })))
            }
            HostMsg::Quit => {
                self.control_lifecycle
                    .observe(ControlLifecycleEvent::HostQuit)?;
                Backend::shutdown(&mut self.backend)?;
                self.control_events.push(SimDoubleControlEvent::Quit);
                Ok(None)
            }
        }
    }

    /// Enqueues an inbound frame into the real shared-memory SPSC ring model.
    ///
    /// # Errors
    ///
    /// Returns [`SimDoubleError`] when no directed ring exists from `src_slot`
    /// to the double's slot, the payload is too large, or the ring is full.
    pub fn enqueue_inbound_frame(
        &mut self,
        src_slot: u32,
        delivery_icount: u64,
        payload: &[u8],
    ) -> Result<(), SimDoubleError> {
        let sequence = self
            .next_inbound_sequence_by_source
            .entry(src_slot)
            .or_insert(0);
        let frame_sequence = *sequence;
        *sequence = sequence.wrapping_add(1);
        self.enqueue_inbound_frame_with_sequence(src_slot, frame_sequence, delivery_icount, payload)
    }

    /// Enqueues an inbound frame with an explicit producer sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`SimDoubleError`] when no directed ring exists from `src_slot`
    /// to the double's slot, the payload is too large, or the ring is full.
    pub fn enqueue_inbound_frame_with_sequence(
        &mut self,
        src_slot: u32,
        sequence: u32,
        delivery_icount: u64,
        payload: &[u8],
    ) -> Result<(), SimDoubleError> {
        let frame = FrameEntry::new(delivery_icount, src_slot, sequence, payload)?;
        self.shmem
            .enqueue_directed_frame(src_slot, self.slot_index, &frame)
    }

    /// Advances the scripted backend toward `horizon`.
    ///
    /// The method consumes one deterministic script step, publishes the same
    /// shared-memory clock/ceiling fields a plugin would touch, drains
    /// deliverable inbound frames through the real SPSC dequeue path, and emits
    /// any scripted outbound frames through the real SPSC enqueue path after
    /// scheduler topology authorization.
    ///
    /// # Errors
    ///
    /// Returns [`SimDoubleError`] when backend advancement, shared-memory clock
    /// publication, frame delivery, scheduler send authorization, or scripted
    /// frame enqueue fails.
    pub fn advance_scripted_quantum(
        &mut self,
        horizon: ExecutionHorizon,
        send_authorizer: &dyn SchedulerSendAuthorizer,
    ) -> Result<AdvanceOutcome, SimDoubleError> {
        self.advance_scripted_quantum_inner(horizon, send_authorizer)
    }

    fn advance_scripted_quantum_inner(
        &mut self,
        horizon: ExecutionHorizon,
        send_authorizer: &dyn SchedulerSendAuthorizer,
    ) -> Result<AdvanceOutcome, SimDoubleError> {
        self.control_lifecycle
            .observe(ControlLifecycleEvent::RunViaSharedMemory)?;
        let current_icount = self.backend.state().icount.retired;
        self.drain_deliverable_inbound_frames(current_icount)?;

        let step = self
            .script
            .candidate(current_icount, horizon.icount.retired);
        let script_target_icount = current_icount
            .saturating_add(step.instruction_budget)
            .min(horizon.icount.retired);
        let earliest_inbound = self
            .shmem
            .earliest_inbound_delivery_key(self.slot_index)?
            .map(|key| key.delivery_icount);
        let target_icount = match earliest_inbound {
            Some(delivery_icount) if delivery_icount <= script_target_icount => delivery_icount,
            _ => script_target_icount,
        };
        let ceiling =
            authorize_sim_double_delivery_ceiling(current_icount, target_icount, earliest_inbound)?;
        self.publish_ceiling_and_reached_icount(ceiling, target_icount)?;
        self.backend.advance_to_horizon(ExecutionHorizon {
            icount: Icount {
                retired: target_icount,
            },
        })?;
        let outcome = if target_icount == horizon.icount.retired {
            AdvanceOutcome::ReachedHorizon
        } else {
            AdvanceOutcome::Paused {
                at: Icount {
                    retired: target_icount,
                },
            }
        };
        self.host_observable_schedule
            .push(SimDoubleHostScheduleEvent::HorizonAdvance {
                from_icount: current_icount,
                requested_icount: horizon.icount.retired,
                reached_icount: target_icount,
                outcome,
            });
        self.drain_deliverable_inbound_frames(target_icount)?;
        let reached_script_target = target_icount == script_target_icount;
        if reached_script_target {
            self.script.consume_candidate();
            for outbound in step.outbound_frames {
                self.enqueue_outbound_frame(outbound, send_authorizer)?;
            }
        }
        Ok(outcome)
    }

    /// Computes the deterministic synthetic execution fingerprint.
    ///
    /// The hash covers the scripted backend state, the ordered control events,
    /// delivered frames, synthetic registers, synthetic memory, and the current
    /// shared-memory slot snapshot.
    pub fn synthetic_fingerprint(&self) -> ExecutionFingerprint {
        let mut hasher = StableHasher::new();
        let backend_hash = self.backend.state().fingerprint();
        hasher.write_tag("crucible.sim-double.synthetic-fingerprint.v1");
        hasher.write_bytes(&backend_hash.bytes);
        hasher.write_u64(u64::from(self.slot_index));
        hasher.write_u64(self.backend.state().icount.retired);
        hasher.write_u64(self.control_events.len() as u64);
        for event in &self.control_events {
            match event {
                SimDoubleControlEvent::HelloAck {
                    proto_version,
                    abi_version,
                    slot_index,
                    node_count,
                } => {
                    hasher.write_tag("hello-ack");
                    hasher.write_u64(u64::from(*proto_version));
                    hasher.write_u64(u64::from(*abi_version));
                    hasher.write_u64(u64::from(*slot_index));
                    hasher.write_u64(u64::from(*node_count));
                }
                SimDoubleControlEvent::Setup { region_len } => {
                    hasher.write_tag("setup");
                    hasher.write_u64(*region_len);
                }
                SimDoubleControlEvent::Quit => hasher.write_tag("quit"),
            }
        }
        hasher.write_u64(self.delivered_frames.len() as u64);
        for frame in &self.delivered_frames {
            hasher.write_tag("delivered-frame");
            hasher.write_u64(u64::from(frame.src_slot));
            hasher.write_u64(u64::from(frame.sequence));
            hasher.write_u64(frame.delivery_icount);
            hasher.write_bytes(&frame.payload);
        }
        for register in self.synthetic_register_file() {
            hasher.write_tag("register");
            hasher.write_u64(register);
        }
        hasher.write_bytes(&self.synthetic_memory_region());
        let slot = self.shmem.slot(self.slot_index);
        hasher.write_u64(slot.current_icount);
        hasher.write_u64(slot.current_ns);
        hasher.write_u64(slot.max_advance_icount);
        hasher.write_u64(u64::from(slot.status));
        hasher.write_u64(u64::from(slot.kind));
        ExecutionFingerprint {
            hash: ContentHash {
                bytes: hasher.finish().bytes,
            },
        }
    }

    /// Returns the synthetic register file used by [`Self::synthetic_fingerprint`].
    #[must_use]
    pub fn synthetic_register_file(&self) -> [u64; 4] {
        let icount = self.backend.state().icount.retired;
        [
            icount,
            self.delivered_frames.len() as u64,
            self.control_events.len() as u64,
            u64::from(self.next_outbound_sequence),
        ]
    }

    /// Returns the synthetic memory region used by [`Self::synthetic_fingerprint`].
    #[must_use]
    pub fn synthetic_memory_region(&self) -> [u8; 32] {
        let fingerprint = self.backend.state().fingerprint();
        let mut memory = fingerprint.bytes;
        for (index, byte) in memory.iter_mut().enumerate() {
            *byte ^= self
                .delivered_frames
                .get(index % self.delivered_frames.len().max(1))
                .and_then(|frame| frame.payload.get(index % frame.payload.len().max(1)))
                .copied()
                .unwrap_or(0);
        }
        memory
    }

    fn snapshot_state(&self) -> SimDoubleSnapshotState {
        SimDoubleSnapshotState {
            backend: self.backend.clone(),
            shmem: self.shmem.clone(),
            script: self.script.clone(),
            control_lifecycle: self.control_lifecycle.clone(),
            next_outbound_sequence: self.next_outbound_sequence,
            next_inbound_sequence_by_source: self.next_inbound_sequence_by_source.clone(),
            delivered_frames: self.delivered_frames.clone(),
            control_events: self.control_events.clone(),
            host_observable_schedule: self.host_observable_schedule.clone(),
        }
    }

    fn restore_snapshot_state(&mut self, state: &SimDoubleSnapshotState) {
        self.backend = state.backend.clone();
        self.shmem = state.shmem.clone();
        self.script = state.script.clone();
        self.control_lifecycle = state.control_lifecycle.clone();
        self.next_outbound_sequence = state.next_outbound_sequence;
        self.next_inbound_sequence_by_source = state.next_inbound_sequence_by_source.clone();
        self.delivered_frames = state.delivered_frames.clone();
        self.control_events = state.control_events.clone();
        self.host_observable_schedule = state.host_observable_schedule.clone();
    }

    fn simulation_checkpoint(&self) -> Checkpoint {
        let mut hasher = StableHasher::new();
        let fingerprint = self.synthetic_fingerprint();
        hasher.write_tag("crucible.sim-double.checkpoint.v1");
        hasher.write_bytes(&fingerprint.hash.bytes);
        hasher.write_u64(self.backend.state().icount.retired);
        hasher.write_u64(self.script.next_step as u64);
        hasher.write_u64(u64::from(self.next_outbound_sequence));
        hasher.write_u64(self.next_inbound_sequence_by_source.len() as u64);
        for (source, sequence) in &self.next_inbound_sequence_by_source {
            hasher.write_u64(u64::from(*source));
            hasher.write_u64(u64::from(*sequence));
        }
        hasher.write_u64(self.delivered_frames.len() as u64);
        hasher.write_u64(self.control_events.len() as u64);
        hasher.write_u64(self.host_observable_schedule.len() as u64);
        let id = ContentHash {
            bytes: hasher.finish().bytes,
        };
        let mut checkpoint = Checkpoint::new(id, fingerprint.hash, CheckpointKind::Fat);
        checkpoint.virtual_time = VirtualTime {
            ticks: self.backend.state().icount.retired,
        };
        checkpoint.node_icounts.insert(
            NodeId {
                name: format!("slot-{}", self.slot_index),
            },
            self.backend.state().icount,
        );
        checkpoint
    }

    fn publish_ceiling_and_reached_icount(
        &self,
        ceiling: AdvanceCeiling,
        reached_icount: u64,
    ) -> Result<(), SimDoubleError> {
        let slot = self.shmem.node_slot(self.slot_index)?;
        slot.publish_scheduler_advance(
            ceiling,
            crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
        )?;
        slot.publish_reached_icount(reached_icount)?;
        Ok(())
    }

    fn drain_deliverable_inbound_frames(
        &mut self,
        current_icount: u64,
    ) -> Result<(), SimDoubleError> {
        while let Some(src_slot) = self.next_deliverable_source(current_icount)? {
            let Some(frame) = self
                .shmem
                .dequeue_directed_frame(src_slot, self.slot_index)?
            else {
                break;
            };
            let payload = frame.payload()?.to_vec();
            let delivered = SimDeliveredFrame {
                src_slot: frame.src_node,
                sequence: frame.seq,
                delivery_icount: frame.delivery_icount,
                payload: payload.clone(),
            };
            self.backend.deliver_input(BackendInput {
                node: NodeId {
                    name: format!("slot-{}", self.slot_index),
                },
                payload,
            })?;
            self.host_observable_schedule
                .push(SimDoubleHostScheduleEvent::FrameDelivery {
                    src_slot: delivered.src_slot,
                    sequence: delivered.sequence,
                    delivery_icount: delivered.delivery_icount,
                    payload: delivered.payload.clone(),
                });
            self.delivered_frames.push(delivered);
        }
        Ok(())
    }

    fn next_deliverable_source(&self, current_icount: u64) -> Result<Option<u32>, SimDoubleError> {
        let mut next = None;
        for src_slot in self.shmem.inbound_sources(self.slot_index) {
            let Some(frame) = self.shmem.peek_directed_frame(src_slot, self.slot_index)? else {
                continue;
            };
            if !frame.is_deliverable_at(current_icount) {
                continue;
            }
            let key = frame.delivery_key();
            if next
                .map(|(_src_slot, next_key): (u32, FrameDeliveryKey)| key < next_key)
                .unwrap_or(true)
            {
                next = Some((src_slot, key));
            }
        }
        Ok(next.map(|(src_slot, _key)| src_slot))
    }

    fn enqueue_outbound_frame(
        &mut self,
        outbound: SimOutboundFrame,
        send_authorizer: &dyn SchedulerSendAuthorizer,
    ) -> Result<(), SimDoubleError> {
        let SimOutboundFrame {
            dst_slot,
            delivery_icount,
            payload,
        } = outbound;
        let producer = sim_scheduler_node_for_slot(self.slot_index);
        let consumer = sim_scheduler_node_for_slot(dst_slot);
        send_authorizer.authorize_cross_node_send(&producer, &consumer)?;

        let sequence = self.next_outbound_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(SimDoubleError::OutboundSequenceOverflow { sequence })?;
        let frame = FrameEntry::new(delivery_icount, self.slot_index, sequence, &payload)?;
        self.shmem
            .enqueue_directed_frame(self.slot_index, dst_slot, &frame)?;
        self.next_outbound_sequence = next_sequence;
        self.host_observable_schedule
            .push(SimDoubleHostScheduleEvent::FrameEmission {
                dst_slot,
                sequence,
                delivery_icount,
                payload,
            });
        Ok(())
    }
}

impl SimulationBackend for SimDouble {
    fn io_inventory_authority(&self) -> crate::BackendIoInventoryAuthority {
        crate::BackendIoInventoryAuthority::SchedulerOwnedModel
    }

    fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        let outcome = self
            .advance_scripted_quantum(
                ExecutionHorizon {
                    icount: Icount {
                        retired: ceiling.ticks,
                    },
                },
                &RejectingSimulationBackendSends,
            )
            .map_err(|source| BackendError::Rejected {
                message: source.to_string(),
            })?;
        Ok(StepObservation::from_advance_outcome(ceiling, outcome))
    }

    fn apply(&mut self, effect: &BackendEffect, at: VirtualTime) -> Result<(), BackendError> {
        let now = self.now();
        if at != now {
            return Err(BackendError::Rejected {
                message: format!(
                    "sim double backend effect at {} does not match scheduler time {}",
                    at.ticks, now.ticks
                ),
            });
        }
        match effect {
            BackendEffect::Noop => Ok(()),
            BackendEffect::DeliverInput(input) => self.backend.deliver_input(input.clone()),
            BackendEffect::Preemption(_) => Ok(()),
            BackendEffect::Shutdown => Backend::shutdown(&mut self.backend),
        }
    }

    fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        let checkpoint = self.simulation_checkpoint();
        self.snapshots.insert(checkpoint.id, self.snapshot_state());
        Ok(BackendSnapshot::new(checkpoint))
    }

    fn restore(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        let Some(state) = self.snapshots.get(&snapshot.checkpoint.id).cloned() else {
            return Err(BackendError::Rejected {
                message: String::from("sim double cannot restore unknown snapshot"),
            });
        };
        self.restore_snapshot_state(&state);
        Ok(())
    }

    fn now(&self) -> VirtualTime {
        VirtualTime {
            ticks: self.backend.state().icount.retired,
        }
    }

    fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
        Ok(FingerprintSample {
            node,
            at: self.now(),
            fingerprint: self.synthetic_fingerprint(),
        })
    }

    fn open_gdbstub(
        &mut self,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<GdbAttachInfo, BackendError> {
        let _ = node;
        let _ = listen;
        Err(BackendError::Unsupported {
            capability: "open_gdbstub",
        })
    }

    fn shutdown(&mut self) -> Result<(), BackendError> {
        Backend::shutdown(&mut self.backend)
    }
}

struct RejectingSimulationBackendSends;

impl SchedulerSendAuthorizer for RejectingSimulationBackendSends {
    fn authorize_cross_node_send(
        &self,
        producer: &SchedulerNodeId,
        consumer: &SchedulerNodeId,
    ) -> Result<crate::SchedulerSendAuthorization, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: format!(
                "simulation backend trait step lacks scheduler send authorization for {} -> {}",
                producer.node.name, consumer.node.name
            ),
        })
    }
}

/// Error returned by [`SimDouble`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SimDoubleError {
    /// Requested shared-memory slot is outside the configured VM node range.
    #[error("sim double slot {slot_index} is outside VM node range 0..{vm_node_count}")]
    SlotOutOfRange {
        /// Requested slot.
        slot_index: u32,
        /// Configured VM node count.
        vm_node_count: u32,
    },
    /// Shared-memory region geometry is invalid.
    #[error("sim double shared-memory region is invalid")]
    RegionLayout {
        /// Underlying layout error.
        #[from]
        source: RegionLayoutError,
    },
    /// A host control frame could not be decoded.
    #[error("sim double control frame decode failed")]
    ControlFrame {
        /// Underlying protocol frame decode error.
        #[from]
        source: FrameDecodeError,
    },
    /// The host/plugin handshake failed shared protocol validation.
    #[error("sim double control handshake failed")]
    Handshake {
        /// Underlying handshake validation error.
        #[from]
        source: HandshakeError,
    },
    /// A control frame violated the shared lifecycle state machine.
    #[error("sim double control lifecycle violation")]
    ControlLifecycle {
        /// Underlying lifecycle validation error.
        #[from]
        source: ControlLifecycleError,
    },
    /// Host assigned a slot that does not match this double.
    #[error("sim double expected slot {expected}, got {actual}")]
    SlotMismatch {
        /// Expected slot.
        expected: u32,
        /// Actual slot.
        actual: u32,
    },
    /// Host advertised a different node count than the shmem region.
    #[error("sim double expected node count {expected}, got {actual}")]
    NodeCountMismatch {
        /// Expected node count.
        expected: u32,
        /// Actual node count.
        actual: u32,
    },
    /// The shared-memory setup header failed ABI validation.
    #[error("sim double setup region validation failed")]
    SetupRegion {
        /// Underlying setup-region validation error.
        #[from]
        source: RegionSetupValidationError,
    },
    /// A frame payload was invalid for the shared-memory ABI.
    #[error("sim double frame entry is invalid")]
    FrameEntry {
        /// Underlying frame-entry error.
        #[from]
        source: FrameEntryError,
    },
    /// Access to the typed shared-memory allocation failed.
    #[error("sim double shared-memory region access failed")]
    RegionAccess {
        /// Underlying region-allocation access error.
        #[from]
        source: RegionAllocationAccessError,
    },
    /// A node slot publish failed.
    #[error("sim double node slot publish failed")]
    NodeSlot {
        /// Underlying node-slot error.
        #[from]
        source: NodeSlotError,
    },
    /// The outbound frame stream exhausted its real plugin sequence range.
    #[error("sim double outbound sequence overflow at {sequence}")]
    OutboundSequenceOverflow {
        /// The sequence value that could not be advanced.
        sequence: u32,
    },
    /// The lookahead ceiling rejected an advance.
    #[error("sim double advance ceiling rejected the requested horizon")]
    Lookahead {
        /// Underlying lookahead-gate error.
        #[from]
        source: crucible_qemu_shmem::LookaheadGateError,
    },
    /// The scheduler rejected a cross-node send under the current topology.
    #[error("sim double scheduler send authorization failed: {source}")]
    SchedulerSendAuthorization {
        /// Underlying scheduler authorization error.
        #[from]
        source: SchedulerError,
    },
    /// The backend rejected an operation.
    #[error("sim double backend operation failed")]
    Backend {
        /// Underlying backend error.
        #[from]
        source: BackendError,
    },
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used)]
mod tests;
