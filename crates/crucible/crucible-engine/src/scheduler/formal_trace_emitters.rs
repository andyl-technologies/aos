//! Channel-gated live formal-trace emitters for [`SingleScheduler`].
//!
//! Every helper checks [`FormalSinkSlot::is_enabled`] before allocating strings,
//! encoding hex prefixes, or touching [`PassiveStreamTap`], guaranteeing zero
//! overhead and zero simulation perturbation when no sink is attached or when
//! the target [`TraceChannel`] is masked off.

use crate::formal_trace::{
    DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES, FormalTraceEvent, PassiveStreamTap, StreamTapConfig,
    TraceChannel, encode_bounded_hex_prefix,
};
use crate::model::{FaultObservation, FaultObservationKind, ResolvedFaultTarget};

use super::*;

/// Formats one [`ResolvedFaultTarget`] into a deterministic human-readable wire label.
#[must_use]
pub fn format_resolved_fault_target(target: &ResolvedFaultTarget) -> String {
    match target {
        ResolvedFaultTarget::NetworkInterface {
            endpoint,
            interface,
        } => format!("{}:{}", endpoint.as_str(), interface.as_str()),
        ResolvedFaultTarget::NetworkSegment { segment, .. } => segment.as_str().to_owned(),
        ResolvedFaultTarget::NetworkMedium { medium, resource } => {
            format!("{}:{}", medium.as_str(), resource.as_str())
        }
        ResolvedFaultTarget::NetworkQueue { owner, queue } => {
            format!("{}:{}", owner.as_str(), queue.as_str())
        }
        ResolvedFaultTarget::NetworkForwarder { forwarder } => forwarder.as_str().to_owned(),
        ResolvedFaultTarget::NetworkPath { path_version, .. } => path_version.as_str().to_owned(),
        ResolvedFaultTarget::NetworkAttachment {
            endpoint,
            interface,
            attachment,
        } => format!(
            "{}:{}:{}",
            endpoint.as_str(),
            interface.as_str(),
            attachment.as_str()
        ),
        ResolvedFaultTarget::NetworkContact {
            endpoint_a,
            endpoint_b,
            contact,
            ..
        } => format!(
            "{}->{}:{}",
            endpoint_a.as_str(),
            endpoint_b.as_str(),
            contact.as_str()
        ),
        ResolvedFaultTarget::BlockDevice { device } => format!("block:{}", device.to_hex()),
        ResolvedFaultTarget::BlockRange {
            device,
            start_byte,
            length_bytes,
        } => format!("block:{}:{start_byte}+{length_bytes}", device.to_hex()),
        ResolvedFaultTarget::StorageController {
            controller,
            namespace_or_path,
        } => format!("{}:{}", controller.as_str(), namespace_or_path.as_str()),
        ResolvedFaultTarget::StorageArray {
            array,
            member_or_path,
        } => format!("{}:{}", array.as_str(), member_or_path.as_str()),
        ResolvedFaultTarget::NinePDevice { device } => format!("ninep:{}", device.to_hex()),
        ResolvedFaultTarget::Node { node } => node.as_str().to_owned(),
        ResolvedFaultTarget::Vcpu { node, vcpu } => format!("{}:vcpu{vcpu}", node.as_str()),
        ResolvedFaultTarget::Register {
            node,
            vcpu,
            register,
            ..
        } => format!("{}:vcpu{vcpu}:{}", node.as_str(), register.as_str()),
        ResolvedFaultTarget::MemoryRange {
            node,
            guest_address,
            length_bytes,
            ..
        } => format!("{}:mem:0x{guest_address:x}+{length_bytes}", node.as_str()),
        ResolvedFaultTarget::Interrupt { node, vector, .. } => {
            format!("{}:irq{vector}", node.as_str())
        }
        ResolvedFaultTarget::ClockSource { node, source } => {
            format!("{}:{}", node.as_str(), source.as_str())
        }
        ResolvedFaultTarget::Accelerator { node, device } => {
            format!("{}:{}", node.as_str(), device.as_str())
        }
    }
}

const fn node_lifecycle_phase_label(state: NodeLifecycle) -> &'static str {
    match state {
        NodeLifecycle::Started => "start",
        NodeLifecycle::Crashed => "crash",
        NodeLifecycle::Hung => "hung",
        NodeLifecycle::Exited => "exit",
    }
}

impl SingleScheduler {
    /// Returns a read-only reference to the attached formal-trace sink slot.
    #[must_use]
    pub const fn formal_sink_slot(&self) -> &crate::formal_trace::FormalSinkSlot {
        &self.formal_sink
    }

    /// Feeds one raw Ethernet frame through the passive L4/L7 [`PassiveStreamTap`]
    /// when [`TraceChannel::NET_STREAM`] is enabled and records every emitted
    /// [`FormalTraceEvent::NetStreamEventObserved`].
    pub(in crate::scheduler) fn observe_stream_tap_frame(
        &mut self,
        virtual_time_ticks: u64,
        link_id: &str,
        payload: &[u8],
    ) {
        if !self.formal_sink.is_enabled(TraceChannel::NET_STREAM) || payload.is_empty() {
            return;
        }
        let tap = self
            .stream_tap
            .get_or_insert_with(|| Box::new(PassiveStreamTap::new(StreamTapConfig::default())));
        let stream_events = tap.observe_ethernet_frame(virtual_time_ticks, link_id, payload);
        for event in stream_events {
            self.formal_sink.emit(TraceChannel::NET_STREAM, || event);
        }
    }

    /// Emits live [`FormalTraceEvent::NetFrameObserved`] records for a network
    /// frame emitted by a VM onto a modeled link (`tx`, plus `split`, `delay`,
    /// and `reorder` when the link resolved those effects).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::scheduler) fn emit_net_frame_observed_tx(
        &self,
        virtual_time_ticks: u64,
        src_node: &NodeId,
        dst_node: &NodeId,
        link: &LinkId,
        seq: u64,
        payload: &[u8],
        effects: &crucible_device::ResolvedNetworkFrameEffects,
        draws: &crucible_device::FrameDraws,
        delivery_count: usize,
    ) {
        if delivery_count == 0 || !self.formal_sink.is_enabled(TraceChannel::NET_FRAMES) {
            return;
        }

        let bytes = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let payload_prefix_hex =
            encode_bounded_hex_prefix(payload, DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES);

        let emit_action = |action: &str| {
            self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                FormalTraceEvent::NetFrameObserved {
                    virtual_time_ticks,
                    src_node: src_node.name.clone(),
                    dst_node: dst_node.name.clone(),
                    link_id: link.name.clone(),
                    priority: 0,
                    seq,
                    bytes,
                    action: action.to_owned(),
                    payload_prefix_hex: payload_prefix_hex.clone(),
                }
            });
        };

        emit_action("tx");

        if delivery_count > 1 {
            emit_action("split");
        }
        if effects.additional_delay_ticks() > 0 || effects.latency_delta_ticks() > 0 {
            emit_action("delay");
        }
        if draws.reorder > 0 {
            emit_action("reorder");
        }
    }

    /// Emits live [`FormalTraceEvent::NetFrameObserved`] (`rx`, `drop`) and
    /// [`FormalTraceEvent::NetStreamEventObserved`] records for one resolved
    /// quantum step.
    pub(in crate::scheduler) fn emit_formal_trace_for_resolved_step(
        &mut self,
        resolved_events: &[ScheduledEvent],
        dropped_messages: &[NetworkMessageDrop],
    ) {
        let emit_frames = self.formal_sink.is_enabled(TraceChannel::NET_FRAMES);
        let emit_stream = self.formal_sink.is_enabled(TraceChannel::NET_STREAM);
        if !emit_frames && !emit_stream {
            return;
        }

        for event in ordered_scheduled_events(resolved_events) {
            match &event.payload {
                ScheduledEventPayload::BackendInput(input) => {
                    let virtual_time_ticks = event.key.virtual_time().ticks;
                    let src_node = &event.key.producer().node.name;
                    let dst_node = &input.node.name;
                    let link_id = format!("{src_node}->{dst_node}");
                    if emit_frames {
                        self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                            FormalTraceEvent::NetFrameObserved {
                                virtual_time_ticks,
                                src_node: src_node.clone(),
                                dst_node: dst_node.clone(),
                                link_id: link_id.clone(),
                                priority: 0,
                                seq: event.key.sequence(),
                                bytes: u32::try_from(input.payload.len()).unwrap_or(u32::MAX),
                                action: String::from("rx"),
                                payload_prefix_hex: encode_bounded_hex_prefix(
                                    &input.payload,
                                    DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES,
                                ),
                            }
                        });
                    }
                    if emit_stream {
                        self.observe_stream_tap_frame(virtual_time_ticks, &link_id, &input.payload);
                    }
                }
                ScheduledEventPayload::IoCompletion(completion)
                    if completion.sub_node.kind == SchedulingNodeKind::Network =>
                {
                    let virtual_time_ticks = completion.delivery_tick.ticks;
                    let link_id = completion.sub_node.node.name.clone();
                    let src_node = event.key.producer().node.name.clone();
                    let dst_node = completion.target.name.clone();
                    if emit_frames {
                        self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                            FormalTraceEvent::NetFrameObserved {
                                virtual_time_ticks,
                                src_node,
                                dst_node,
                                link_id: link_id.clone(),
                                priority: 0,
                                seq: u64::from(completion.source_delivery.seq),
                                bytes: u32::try_from(completion.payload.len()).unwrap_or(u32::MAX),
                                action: String::from("rx"),
                                payload_prefix_hex: encode_bounded_hex_prefix(
                                    &completion.payload,
                                    DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES,
                                ),
                            }
                        });
                    }
                    if emit_stream {
                        self.observe_stream_tap_frame(
                            virtual_time_ticks,
                            &link_id,
                            &completion.payload,
                        );
                    }
                }
                ScheduledEventPayload::IoCompletion(_) | ScheduledEventPayload::Control(_) => {}
            }
        }

        if emit_frames {
            self.emit_formal_trace_for_message_drops(dropped_messages);
        }
    }

    /// Emits [`FormalTraceEvent::NetFrameObserved`] with `action = "drop"` for
    /// modeled network drops.
    pub(in crate::scheduler) fn emit_formal_trace_for_message_drops(
        &self,
        drops: &[NetworkMessageDrop],
    ) {
        if !self.formal_sink.is_enabled(TraceChannel::NET_FRAMES) {
            return;
        }
        for drop in drops {
            self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                FormalTraceEvent::NetFrameObserved {
                    virtual_time_ticks: drop.at.ticks,
                    src_node: drop.from.name.clone(),
                    dst_node: drop.to.name.clone(),
                    link_id: drop.link.name.clone(),
                    priority: 0,
                    seq: 0,
                    bytes: 0,
                    action: String::from("drop"),
                    payload_prefix_hex: String::new(),
                }
            });
        }
    }

    /// Emits channel-gated formal trace events for appended black-box and
    /// white-box [`ObservableEvent`] records.
    pub(in crate::scheduler) fn emit_formal_trace_for_observable_events(
        &mut self,
        events: &[ObservableEvent],
    ) {
        let emit_frames = self.formal_sink.is_enabled(TraceChannel::NET_FRAMES);
        let emit_stream = self.formal_sink.is_enabled(TraceChannel::NET_STREAM);
        let emit_markers = self.formal_sink.is_enabled(TraceChannel::GUEST_MARKERS);
        let emit_lifecycle = self.formal_sink.is_enabled(TraceChannel::LIFECYCLE);
        if !emit_frames && !emit_stream && !emit_markers && !emit_lifecycle {
            return;
        }

        for event in events {
            let ticks = event.at().ticks;
            match event.payload() {
                ObservableEventPayload::NetworkDelivered { link, payload } => {
                    let link_id = link.as_ref().map(|id| id.name.clone()).unwrap_or_default();
                    if emit_frames {
                        self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                            FormalTraceEvent::NetFrameObserved {
                                virtual_time_ticks: ticks,
                                src_node: String::new(),
                                dst_node: String::new(),
                                link_id: link_id.clone(),
                                priority: 0,
                                seq: 0,
                                bytes: u32::try_from(payload.len()).unwrap_or(u32::MAX),
                                action: String::from("rx"),
                                payload_prefix_hex: encode_bounded_hex_prefix(
                                    payload,
                                    DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES,
                                ),
                            }
                        });
                    }
                    if emit_stream {
                        self.observe_stream_tap_frame(ticks, &link_id, payload);
                    }
                }
                ObservableEventPayload::GuestMarker {
                    node,
                    marker,
                    retired_icount,
                }
                | ObservableEventPayload::CoverageMarker {
                    node,
                    marker,
                    retired_icount,
                } => {
                    if emit_markers {
                        self.formal_sink.emit(TraceChannel::GUEST_MARKERS, || {
                            FormalTraceEvent::GuestMarkerObserved {
                                virtual_time_ticks: ticks,
                                node_id: node.name.clone(),
                                tag: marker.name.clone(),
                                value: retired_icount.retired,
                            }
                        });
                    }
                }
                ObservableEventPayload::GuestSemanticMarker {
                    node,
                    marker,
                    instance,
                    retired_icount,
                    ..
                } => {
                    if emit_markers {
                        self.formal_sink.emit(TraceChannel::GUEST_MARKERS, || {
                            FormalTraceEvent::GuestMarkerObserved {
                                virtual_time_ticks: ticks,
                                node_id: node.name.clone(),
                                tag: format!("{marker}:{instance}"),
                                value: retired_icount.retired,
                            }
                        });
                    }
                }
                ObservableEventPayload::GuestAssertionMarker { node, marker, .. } => {
                    if emit_markers {
                        self.formal_sink.emit(TraceChannel::GUEST_MARKERS, || {
                            FormalTraceEvent::GuestMarkerObserved {
                                virtual_time_ticks: ticks,
                                node_id: node.name.clone(),
                                tag: marker.id.name.clone(),
                                value: u64::from(marker.condition),
                            }
                        });
                    }
                }
                ObservableEventPayload::NodeState { node, state } => {
                    if emit_lifecycle {
                        self.formal_sink.emit(TraceChannel::LIFECYCLE, || {
                            FormalTraceEvent::NodeLifecycleObserved {
                                virtual_time_ticks: ticks,
                                node_id: node.name.clone(),
                                phase: node_lifecycle_phase_label(*state).to_owned(),
                            }
                        });
                    }
                }
                ObservableEventPayload::ConsoleOutput { .. }
                | ObservableEventPayload::CoverageBlock { .. }
                | ObservableEventPayload::AssertionProximity { .. }
                | ObservableEventPayload::MemorySample { .. }
                | ObservableEventPayload::IoCompletion { .. }
                | ObservableEventPayload::AssertionStateChanged { .. }
                | ObservableEventPayload::AssertionEvaluated { .. }
                | ObservableEventPayload::GuestMeasurement { .. } => {}
            }
        }
    }

    /// Emits [`FormalTraceEvent::AppliedFaultObserved`] records for appended
    /// signal-driven [`FaultObservation`] entries.
    pub(in crate::scheduler) fn emit_formal_trace_for_fault_observations(
        &self,
        observations: &[FaultObservation],
    ) {
        if !self.formal_sink.is_enabled(TraceChannel::FAULT_SIGNAL) {
            return;
        }
        for observation in observations {
            let active = match observation.kind {
                FaultObservationKind::BindingActivation
                | FaultObservationKind::EffectApplied
                | FaultObservationKind::EffectCommitted => true,
                FaultObservationKind::BindingDeactivation => false,
                _ => continue,
            };
            self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
                FormalTraceEvent::AppliedFaultObserved {
                    virtual_time_ticks: observation.coordinate.virtual_ticks,
                    fault_id: observation.binding.as_ref().map_or_else(
                        || observation.evidence.to_hex(),
                        |id| id.as_str().to_owned(),
                    ),
                    target: observation
                        .target
                        .as_ref()
                        .map(format_resolved_fault_target)
                        .unwrap_or_default(),
                    kind: observation.kind.as_str().to_owned(),
                    active,
                }
            });
        }
    }

    /// Emits [`FormalTraceEvent::LinkStateChanged`] records for effective
    /// scheduler topology edge additions, updates, restores, and removals.
    pub(in crate::scheduler) fn emit_formal_trace_for_topology_effect(
        &self,
        virtual_time_ticks: u64,
        effect: &SchedulerTopologyChangeEffect,
    ) {
        if !self.formal_sink.is_enabled(TraceChannel::NET_FRAMES) {
            return;
        }
        match effect {
            SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(edges)
            | SchedulerTopologyChangeEffect::UpdateEffectiveEdges(edges)
            | SchedulerTopologyChangeEffect::RestoreEffectiveEdges(edges) => {
                for edge in edges {
                    self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                        FormalTraceEvent::LinkStateChanged {
                            virtual_time_ticks,
                            link_id: format!("{}->{}", edge.from.node.name, edge.to.node.name),
                            up: true,
                            bandwidth_bps: 0,
                            rtt_us: edge.minimum_latency.ticks.saturating_mul(2),
                            loss_ppm: 0,
                            beam_id: String::new(),
                        }
                    });
                }
            }
            SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints) => {
                for endpoint in endpoints {
                    self.formal_sink.emit(TraceChannel::NET_FRAMES, || {
                        FormalTraceEvent::LinkStateChanged {
                            virtual_time_ticks,
                            link_id: format!(
                                "{}->{}",
                                endpoint.from.node.name, endpoint.to.node.name
                            ),
                            up: false,
                            bandwidth_bps: 0,
                            rtt_us: 0,
                            loss_ppm: 1_000_000,
                            beam_id: String::new(),
                        }
                    });
                }
            }
        }
    }

    /// Emits [`FormalTraceEvent::CheckpointEpochTransition`] when a node
    /// checkpoint anchor is recorded or restored.
    pub(in crate::scheduler) fn emit_formal_trace_for_node_checkpoint(
        &self,
        node: &NodeId,
        epoch: u64,
        vm_state: &str,
        valid: bool,
    ) {
        self.formal_sink.emit(TraceChannel::HOT_FORK_CKPT, || {
            FormalTraceEvent::CheckpointEpochTransition {
                node_id: node.name.clone(),
                epoch,
                vm_state: vm_state.to_owned(),
                valid,
            }
        });
    }
}
