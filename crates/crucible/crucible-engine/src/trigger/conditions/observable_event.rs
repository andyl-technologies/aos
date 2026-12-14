//! Observable event records and typed payloads visible to condition evaluation.

use super::*;

/// One observable event visible to condition evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObservableEvent {
    pub(in crate::trigger) at: VirtualTime,
    pub(in crate::trigger) payload: ObservableEventPayload,
}

impl ObservableEvent {
    /// Builds a delivered-network-frame observation.
    #[must_use]
    pub fn network_delivered(
        at: VirtualTime,
        link: Option<LinkId>,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::NetworkDelivered {
                link,
                payload: payload.into(),
            },
        }
    }

    /// Builds a console-output observation.
    #[must_use]
    pub fn console_output(at: VirtualTime, node: NodeId, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::ConsoleOutput {
                node,
                bytes: bytes.into(),
            },
        }
    }

    /// Builds a TCG-exec basic-block coverage observation.
    #[must_use]
    pub fn coverage_block(
        execution_icount: Icount,
        node: NodeId,
        guest_pc: u64,
        block_len: u32,
    ) -> Self {
        Self {
            at: VirtualTime {
                ticks: execution_icount.retired,
            },
            payload: ObservableEventPayload::CoverageBlock {
                execution_icount,
                node,
                guest_pc,
                block_len,
            },
        }
    }

    /// Builds a white-box named coverage-marker observation.
    #[must_use]
    pub fn coverage_marker(retired_icount: Icount, node: NodeId, marker: MarkerId) -> Self {
        Self {
            at: VirtualTime {
                ticks: retired_icount.retired,
            },
            payload: ObservableEventPayload::CoverageMarker {
                retired_icount,
                node,
                marker,
            },
        }
    }

    /// Builds an assertion-proximity steering observation.
    #[must_use]
    pub fn assertion_proximity(
        at: VirtualTime,
        assertion: AssertionId,
        quantifier: AssertionQuantifierKind,
        distance: u128,
        node: Option<NodeId>,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::AssertionProximity {
                assertion,
                quantifier,
                distance,
                node,
            },
        }
    }

    /// Builds a deterministic memory/register sample observation.
    #[must_use]
    pub fn memory_sample(
        at: VirtualTime,
        sample_icount: Icount,
        node: NodeId,
        place: ResolvedMemPlace,
        value: u64,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::MemorySample {
                sample_icount,
                node,
                place,
                value,
            },
        }
    }

    /// Builds a deterministic I/O completion observation.
    #[must_use]
    pub fn io_completion(
        at: VirtualTime,
        node: NodeId,
        kind: IoEventKind,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::IoCompletion {
                node,
                kind,
                payload: payload.into(),
            },
        }
    }

    /// Builds a node-lifecycle observation.
    #[must_use]
    pub fn node_state(at: VirtualTime, node: NodeId, state: NodeLifecycle) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::NodeState { node, state },
        }
    }

    /// Builds a causal assertion-state-change observation.
    #[must_use]
    pub fn assertion_state_changed(
        at: VirtualTime,
        name: AssertionId,
        state: AssertionPhase,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::AssertionStateChanged { name, state },
        }
    }

    /// Builds a causal assertion-evaluation observation.
    #[must_use]
    pub fn assertion_evaluated(
        at: VirtualTime,
        name: AssertionId,
        flavor: AssertionQuantifierKind,
        condition: bool,
        message: impl Into<String>,
        details: Vec<GuestAssertionDetail>,
    ) -> Self {
        Self {
            at,
            payload: ObservableEventPayload::AssertionEvaluated {
                name,
                flavor,
                condition,
                message: message.into(),
                details,
            },
        }
    }

    /// Builds an optional white-box guest-marker observation.
    #[must_use]
    pub fn guest_marker(retired_icount: Icount, node: NodeId, marker: MarkerId) -> Self {
        Self {
            at: VirtualTime {
                ticks: retired_icount.retired,
            },
            payload: ObservableEventPayload::GuestMarker {
                retired_icount,
                node,
                marker,
            },
        }
    }

    /// Builds one typed white-box guest-measurement observation.
    #[must_use]
    pub fn guest_measurement(
        retired_icount: Icount,
        node: NodeId,
        event: GuestMeasurementEvent,
    ) -> Self {
        Self {
            at: VirtualTime {
                ticks: retired_icount.retired,
            },
            payload: ObservableEventPayload::GuestMeasurement {
                retired_icount,
                node,
                event,
            },
        }
    }

    /// Builds one typed white-box guest semantic-marker observation.
    #[must_use]
    pub fn guest_semantic_marker(
        retired_icount: Icount,
        node: NodeId,
        marker: impl Into<String>,
        instance: impl Into<String>,
        details: Vec<GuestSemanticMarkerDetail>,
    ) -> Self {
        Self {
            at: VirtualTime {
                ticks: retired_icount.retired,
            },
            payload: ObservableEventPayload::GuestSemanticMarker {
                retired_icount,
                node,
                marker: marker.into(),
                instance: instance.into(),
                details,
            },
        }
    }

    /// Builds an optional white-box assertion-marker observation.
    #[must_use]
    pub fn guest_assertion_marker(
        retired_icount: Icount,
        node: NodeId,
        marker: GuestAssertionMarker,
    ) -> Self {
        Self {
            at: VirtualTime {
                ticks: retired_icount.retired,
            },
            payload: ObservableEventPayload::GuestAssertionMarker {
                retired_icount,
                node,
                marker,
            },
        }
    }

    /// Returns the deterministic virtual-time coordinate of the observation.
    #[must_use]
    pub fn at(&self) -> VirtualTime {
        self.at
    }

    /// Returns the VM node that supplied this backend observation, when any.
    pub(crate) fn backend_node(&self) -> Option<&NodeId> {
        match &self.payload {
            ObservableEventPayload::ConsoleOutput { node, .. }
            | ObservableEventPayload::CoverageBlock { node, .. }
            | ObservableEventPayload::CoverageMarker { node, .. }
            | ObservableEventPayload::MemorySample { node, .. }
            | ObservableEventPayload::IoCompletion { node, .. }
            | ObservableEventPayload::NodeState { node, .. }
            | ObservableEventPayload::GuestMarker { node, .. }
            | ObservableEventPayload::GuestMeasurement { node, .. }
            | ObservableEventPayload::GuestSemanticMarker { node, .. }
            | ObservableEventPayload::GuestAssertionMarker { node, .. } => Some(node),
            ObservableEventPayload::AssertionProximity { node, .. } => node.as_ref(),
            ObservableEventPayload::NetworkDelivered { .. }
            | ObservableEventPayload::AssertionStateChanged { .. }
            | ObservableEventPayload::AssertionEvaluated { .. } => None,
        }
    }

    /// Replaces the scheduler-time coordinate after physical-counter projection.
    pub(crate) fn with_scheduler_time(mut self, at: VirtualTime) -> Self {
        self.at = at;
        self
    }

    /// Stamps a polled guest observation at the boundary where it becomes visible.
    ///
    /// The payload retains its physical instruction count. The event time is the
    /// condition-evaluation coordinate, so a pulse cannot fall behind a later
    /// scheduler boundary while backend evidence is being committed. Resolved
    /// I/O completions and scheduler-owned node states keep their exact event
    /// coordinates; they do not originate from this backend poll.
    pub(crate) fn normalize_backend_poll_boundary(mut self, boundary: VirtualTime) -> Self {
        if matches!(
            &self.payload,
            ObservableEventPayload::ConsoleOutput { .. }
                | ObservableEventPayload::CoverageBlock { .. }
                | ObservableEventPayload::CoverageMarker { .. }
                | ObservableEventPayload::MemorySample { .. }
                | ObservableEventPayload::GuestMarker { .. }
                | ObservableEventPayload::GuestMeasurement { .. }
                | ObservableEventPayload::GuestSemanticMarker { .. }
                | ObservableEventPayload::GuestAssertionMarker { .. }
        ) {
            self.at = self.at.max(boundary);
        }
        self
    }

    /// Returns the typed observable payload.
    #[must_use]
    pub fn payload(&self) -> &ObservableEventPayload {
        &self.payload
    }

    /// Returns the required black-box surface category for this event, if any.
    #[must_use]
    pub fn black_box_observation_kind(&self) -> Option<BlackBoxObservationKind> {
        self.payload.black_box_observation_kind()
    }

    /// Returns the OS-agnostic black-box contract for this event, if any.
    #[must_use]
    pub fn black_box_observation_contract(&self) -> Option<BlackBoxObservationContract> {
        self.payload.black_box_observation_contract()
    }
}

/// Typed observable event payloads used by condition leaves.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ObservableEventPayload {
    /// A network frame was delivered at RESOLVE.
    NetworkDelivered {
        /// Link where the frame was delivered, when known.
        link: Option<LinkId>,
        /// Delivered frame payload bytes.
        payload: Vec<u8>,
    },
    /// Console or serial bytes were captured for a node.
    ConsoleOutput {
        /// Node whose console stream produced the bytes.
        node: NodeId,
        /// Captured console bytes.
        bytes: Vec<u8>,
    },
    /// A TCG-exec basic-block coverage observation became visible.
    CoverageBlock {
        /// Exact guest instruction count at which the block executed.
        execution_icount: Icount,
        /// Node that executed the block.
        node: NodeId,
        /// Guest program counter for the block.
        guest_pc: u64,
        /// Translated block length supplied by QEMU.
        block_len: u32,
    },
    /// A white-box named coverage marker became visible.
    CoverageMarker {
        /// Exact guest instruction count where the marker retired.
        retired_icount: Icount,
        /// Node that emitted the marker.
        node: NodeId,
        /// Stable marker identity carried by the doorbell payload.
        marker: MarkerId,
    },
    /// An assertion-proximity distance became visible as steering-only feedback.
    AssertionProximity {
        /// Assertion whose predicate produced this distance.
        assertion: AssertionId,
        /// Assertion quantifier that owns the steering obligation.
        quantifier: AssertionQuantifierKind,
        /// Non-negative structural distance; zero means satisfied.
        distance: u128,
        /// Optional node associated with the distance.
        node: Option<NodeId>,
    },
    /// A deterministic guest memory or register sample became visible.
    MemorySample {
        /// Exact guest instruction count at which the sample was taken.
        sample_icount: Icount,
        /// Node whose memory/register was sampled.
        node: NodeId,
        /// Host-resolved place that was sampled.
        place: ResolvedMemPlace,
        /// Unsigned sampled value.
        value: u64,
    },
    /// A deterministic device I/O completion became visible.
    IoCompletion {
        /// Node that observes the completion.
        node: NodeId,
        /// Completion class.
        kind: IoEventKind,
        /// Completion payload bytes.
        payload: Vec<u8>,
    },
    /// A node entered a lifecycle state.
    NodeState {
        /// Node whose lifecycle changed.
        node: NodeId,
        /// Lifecycle state entered by the node.
        state: NodeLifecycle,
    },
    /// A named assertion entered a terminal state.
    AssertionStateChanged {
        /// Assertion whose state changed.
        name: AssertionId,
        /// Terminal assertion state entered at this log point.
        state: AssertionPhase,
    },
    /// A named assertion was evaluated at this log point.
    AssertionEvaluated {
        /// Assertion whose predicate was evaluated.
        name: AssertionId,
        /// Assertion quantifier or marker flavor evaluated.
        flavor: AssertionQuantifierKind,
        /// Boolean condition value observed by the assertion fold.
        condition: bool,
        /// Human-readable assertion message.
        message: String,
        /// Structured assertion details retained for projections.
        details: Vec<GuestAssertionDetail>,
    },
    /// An optional white-box doorbell marker was observed.
    GuestMarker {
        /// Exact guest instruction count where the doorbell retired.
        retired_icount: Icount,
        /// Node that emitted the marker.
        node: NodeId,
        /// Stable marker identity carried by the doorbell payload.
        marker: MarkerId,
    },
    /// A typed guest measurement-protocol message was observed.
    GuestMeasurement {
        /// Exact guest instruction count where the doorbell retired.
        retired_icount: Icount,
        /// Node that emitted the message.
        node: NodeId,
        /// Exact bounded measurement message.
        event: GuestMeasurementEvent,
    },
    /// A typed semantic marker with an exact instance key was observed.
    GuestSemanticMarker {
        /// Exact guest instruction count where the doorbell retired.
        retired_icount: Icount,
        /// Node that emitted the marker.
        node: NodeId,
        /// Scenario-declared marker identity.
        marker: String,
        /// Guest-supplied semantic instance key.
        instance: String,
        /// Strictly ordered bounded typed details.
        details: Vec<GuestSemanticMarkerDetail>,
    },
    /// An optional white-box assertion marker was observed.
    GuestAssertionMarker {
        /// Exact guest instruction count where the doorbell retired.
        retired_icount: Icount,
        /// Node that emitted the marker.
        node: NodeId,
        /// Assertion marker payload carried by the doorbell.
        marker: GuestAssertionMarker,
    },
}

impl ObservableEventPayload {
    /// Returns the required black-box surface category for this payload, if any.
    #[must_use]
    pub fn black_box_observation_kind(&self) -> Option<BlackBoxObservationKind> {
        match self {
            Self::NetworkDelivered { .. } => Some(BlackBoxObservationKind::NetworkTraffic),
            Self::ConsoleOutput { .. } => Some(BlackBoxObservationKind::ConsoleSerialOutput),
            Self::CoverageBlock { .. } => Some(BlackBoxObservationKind::BasicBlockCoverage),
            Self::MemorySample { .. } => Some(BlackBoxObservationKind::ArchitecturalStateSample),
            Self::IoCompletion {
                kind:
                    IoEventKind::BlockRead
                    | IoEventKind::BlockWrite
                    | IoEventKind::Fsync
                    | IoEventKind::NineP,
                ..
            } => Some(BlackBoxObservationKind::DiskOrNinePIo),
            Self::IoCompletion {
                kind: IoEventKind::Network,
                ..
            } => Some(BlackBoxObservationKind::NetworkTraffic),
            Self::NodeState {
                state: NodeLifecycle::Started | NodeLifecycle::Exited,
                ..
            } => Some(BlackBoxObservationKind::RunOutcome),
            Self::NodeState {
                state: NodeLifecycle::Crashed | NodeLifecycle::Hung,
                ..
            } => Some(BlackBoxObservationKind::CrashOrHangDetection),
            Self::CoverageMarker { .. }
            | Self::AssertionProximity { .. }
            | Self::AssertionStateChanged { .. }
            | Self::AssertionEvaluated { .. }
            | Self::IoCompletion {
                kind: IoEventKind::Any,
                ..
            }
            | Self::GuestMarker { .. }
            | Self::GuestMeasurement { .. }
            | Self::GuestSemanticMarker { .. }
            | Self::GuestAssertionMarker { .. } => None,
        }
    }

    /// Returns the OS-agnostic black-box contract for this payload, if any.
    #[must_use]
    pub fn black_box_observation_contract(&self) -> Option<BlackBoxObservationContract> {
        self.black_box_observation_kind()
            .map(BlackBoxObservationKind::contract)
    }
}
