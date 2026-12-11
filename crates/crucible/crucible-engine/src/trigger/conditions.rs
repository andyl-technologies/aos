//! Observable events, condition leaves, checked log prefixes, and state facts.

use super::*;

mod append;
mod host_oracle;

pub(crate) use host_oracle::SearchScheduleNamedPredicateHostOracle;
#[cfg(any(debug_assertions, feature = "test-support"))]
pub(crate) use host_oracle::unchecked_host_assertion_oracle_for_test;
pub use host_oracle::*;

/// One observable event visible to condition evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObservableEvent {
    pub(super) at: VirtualTime,
    pub(super) payload: ObservableEventPayload,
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

/// One canonical reduced rational retained from a guest metric message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct GuestMeasurementRational {
    /// Whether the nonzero numerator is negative.
    pub negative: bool,
    /// Unsigned numerator magnitude.
    pub numerator: u128,
    /// Positive denominator.
    pub denominator: u128,
}

/// One bounded typed value retained from the white-box guest protocol.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum GuestMeasurementValue {
    /// Signed 64-bit integer.
    Signed(i64),
    /// Unsigned 64-bit integer.
    Unsigned(u64),
    /// Canonical reduced rational.
    Rational(GuestMeasurementRational),
    /// Boolean value.
    Boolean(bool),
    /// Canonical enumerated identifier.
    Enumerated(String),
    /// Bounded signed integer vector.
    SignedVector(Vec<i64>),
    /// Bounded unsigned integer vector.
    UnsignedVector(Vec<u64>),
}

/// One white-box measurement protocol event.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum GuestMeasurementEvent {
    /// A semantic measurement instance began.
    Begin {
        /// Scenario-declared measurement identity.
        measurement: String,
        /// Guest-supplied semantic instance key.
        instance: String,
    },
    /// One typed metric sample was observed.
    Sample {
        /// Scenario-declared measurement identity.
        measurement: String,
        /// Guest-supplied semantic instance key.
        instance: String,
        /// Scenario-declared metric identity.
        metric: String,
        /// Exact typed sample value.
        value: GuestMeasurementValue,
    },
    /// A semantic measurement instance ended.
    End {
        /// Scenario-declared measurement identity.
        measurement: String,
        /// Guest-supplied semantic instance key.
        instance: String,
    },
}

/// One canonical typed detail retained by a semantic marker.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct GuestSemanticMarkerDetail {
    /// Canonical detail key.
    pub key: String,
    /// Exact typed detail value.
    pub value: GuestMeasurementValue,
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

/// Assertion flavor carried by a white-box doorbell assertion marker.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum GuestAssertionKind {
    /// Invariant marker; any false observation violates the assertion.
    Always,
    /// Liveness marker; at least one true observation is required.
    Sometimes,
    /// Coverage marker; true observation satisfies reachability.
    Reachable,
    /// Unreachable dual; any true observation violates the assertion.
    Unreachable,
}

/// One structured key/value detail carried by a guest assertion marker.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct GuestAssertionDetail {
    /// Stable detail key.
    pub key: String,
    /// Stable detail value.
    pub value: String,
}

impl GuestAssertionDetail {
    /// Builds one guest assertion detail field.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// Assertion payload carried by a white-box doorbell marker.
///
/// The payload is observational: it is stored in the event log and can drive
/// assertion finalization, but it does not feed scheduler decisions or node
/// fingerprints.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct GuestAssertionMarker {
    /// Stable assertion id in the marker/assertion namespace.
    pub id: AssertionId,
    /// Human-readable assertion message.
    pub message: String,
    /// Quantifier flavor declared by the marker payload.
    pub kind: GuestAssertionKind,
    /// Boolean truth value observed at the doorbell retirement point.
    pub condition: bool,
    /// Whether this marker is catalog-declared and must be hit to avoid failure.
    pub must_hit: bool,
    /// Structured marker details for later violation records.
    pub details: Vec<GuestAssertionDetail>,
    /// Source location supplied by the guest emitter.
    pub location: String,
}

impl GuestAssertionMarker {
    /// Builds a white-box assertion marker payload.
    #[must_use]
    pub fn new(
        id: AssertionId,
        message: impl Into<String>,
        kind: GuestAssertionKind,
        condition: bool,
        must_hit: bool,
        details: Vec<GuestAssertionDetail>,
        location: impl Into<String>,
    ) -> Self {
        Self {
            id,
            message: message.into(),
            kind,
            condition,
            must_hit,
            details,
            location: location.into(),
        }
    }
}

/// Converts a decoded white-box doorbell marker payload into engine event-log semantics.
///
/// Assertion payloads become [`ObservableEvent::guest_assertion_marker`] events,
/// so the existing host assertion finalizer consumes the shared marker fields.
/// Coverage payloads become named coverage-marker observations. Diagnostic
/// event and lifecycle payloads become observational guest-marker identities, so
/// they do not masquerade as black-box node lifecycle observations. Measurement
/// and semantic-marker payloads retain their bounded typed fields in dedicated
/// observational variants for scenario-aware campaign validation. The in-band
/// random-request kind returns [`None`] because it is handled by the app-random
/// decision path instead of the observational marker path.
#[must_use]
pub fn observable_event_from_whitebox_marker_payload(
    retired_icount: Icount,
    node: NodeId,
    payload: &crucible_qemu_protocol::WhiteboxMarkerPayload,
) -> Option<ObservableEvent> {
    match payload {
        crucible_qemu_protocol::WhiteboxMarkerPayload::Assertion(assertion) => {
            Some(ObservableEvent::guest_assertion_marker(
                retired_icount,
                node,
                guest_assertion_marker_from_whitebox_body(assertion),
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::Lifecycle(event) => {
            Some(ObservableEvent::guest_marker(
                retired_icount,
                node,
                MarkerId::from_name(format!("lifecycle.{}", event.semantic_label())),
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::Event(event) => {
            Some(ObservableEvent::guest_marker(
                retired_icount,
                node,
                MarkerId::from_name(event.name.clone()),
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::Coverage(coverage) => {
            Some(ObservableEvent::coverage_marker(
                retired_icount,
                node,
                MarkerId::from_name(coverage.point.clone()),
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::MeasurementBegin(boundary) => {
            Some(ObservableEvent::guest_measurement(
                retired_icount,
                node,
                GuestMeasurementEvent::Begin {
                    measurement: boundary.measurement.clone(),
                    instance: boundary.instance.clone(),
                },
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::MetricSample(sample) => {
            Some(ObservableEvent::guest_measurement(
                retired_icount,
                node,
                GuestMeasurementEvent::Sample {
                    measurement: sample.measurement.clone(),
                    instance: sample.instance.clone(),
                    metric: sample.metric.clone(),
                    value: guest_measurement_value_from_whitebox(&sample.value),
                },
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::MeasurementEnd(boundary) => {
            Some(ObservableEvent::guest_measurement(
                retired_icount,
                node,
                GuestMeasurementEvent::End {
                    measurement: boundary.measurement.clone(),
                    instance: boundary.instance.clone(),
                },
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::SemanticMarker(marker) => {
            Some(ObservableEvent::guest_semantic_marker(
                retired_icount,
                node,
                marker.marker.clone(),
                marker.instance.clone(),
                marker
                    .details
                    .iter()
                    .map(|detail| GuestSemanticMarkerDetail {
                        key: detail.key.clone(),
                        value: guest_measurement_value_from_whitebox(&detail.value),
                    })
                    .collect(),
            ))
        }
        crucible_qemu_protocol::WhiteboxMarkerPayload::RandomRequest(_) => None,
    }
}

fn guest_measurement_value_from_whitebox(
    value: &crucible_qemu_protocol::WhiteboxMeasurementValue,
) -> GuestMeasurementValue {
    match value {
        crucible_qemu_protocol::WhiteboxMeasurementValue::Signed(value) => {
            GuestMeasurementValue::Signed(*value)
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::Unsigned(value) => {
            GuestMeasurementValue::Unsigned(*value)
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::Rational(value) => {
            GuestMeasurementValue::Rational(GuestMeasurementRational {
                negative: value.negative,
                numerator: value.numerator,
                denominator: value.denominator,
            })
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::Boolean(value) => {
            GuestMeasurementValue::Boolean(*value)
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::Enumerated(value) => {
            GuestMeasurementValue::Enumerated(value.clone())
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::SignedVector(value) => {
            GuestMeasurementValue::SignedVector(value.clone())
        }
        crucible_qemu_protocol::WhiteboxMeasurementValue::UnsignedVector(value) => {
            GuestMeasurementValue::UnsignedVector(value.clone())
        }
    }
}

pub(crate) fn guest_assertion_marker_from_whitebox_body(
    body: &crucible_qemu_protocol::WhiteboxAssertionMarkerBody,
) -> GuestAssertionMarker {
    GuestAssertionMarker::new(
        AssertionId::from_name(body.id.clone()),
        body.message.clone(),
        guest_assertion_kind_from_whitebox_flavor(body.flavor),
        body.condition,
        body.must_hit,
        body.details
            .iter()
            .map(|detail| GuestAssertionDetail::new(detail.key.clone(), detail.value.clone()))
            .collect(),
        body.location.clone(),
    )
}

pub(super) fn guest_assertion_kind_from_whitebox_flavor(
    flavor: crucible_qemu_protocol::WhiteboxAssertionMarkerFlavor,
) -> GuestAssertionKind {
    match flavor {
        crucible_qemu_protocol::WhiteboxAssertionMarkerFlavor::Always => GuestAssertionKind::Always,
        crucible_qemu_protocol::WhiteboxAssertionMarkerFlavor::Sometimes => {
            GuestAssertionKind::Sometimes
        }
        crucible_qemu_protocol::WhiteboxAssertionMarkerFlavor::Reachable => {
            GuestAssertionKind::Reachable
        }
        crucible_qemu_protocol::WhiteboxAssertionMarkerFlavor::Unreachable => {
            GuestAssertionKind::Unreachable
        }
    }
}

/// One leaf predicate request made by the shared condition evaluator.
///
/// The shared evaluator centralizes leaf dispatch so assertions and triggers
/// cannot use different boolean composition code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionLeaf<'a> {
    /// A named host-side predicate resolved over the current event-log point.
    Named {
        /// Stable predicate name.
        name: &'a str,
        /// Declared nodes referenced by the predicate.
        nodes: &'a [NodeId],
    },
    /// A named white-box marker resolved over the current event-log point.
    GuestMarker {
        /// Stable marker identity.
        marker: &'a MarkerId,
    },
}

/// Oracle for condition leaves at one deterministic evaluation point.
pub trait ConditionLeafOracle {
    /// Returns whether one leaf predicate is true.
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool;
}

impl<F> ConditionLeafOracle for F
where
    F: for<'leaf> FnMut(ConditionLeaf<'leaf>) -> bool,
{
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        self(leaf)
    }
}

/// Shared evaluator used by both assertion and trigger consumers.
pub trait ConditionEvaluator: condition_evaluator_sealed::Sealed {
    /// Returns the deterministic point where this evaluator observes the log.
    fn evaluation_point(&self) -> EventEvaluationPoint;

    /// Returns the event-log prefix identity observed by this evaluator.
    fn event_log_offset(&self) -> EventLogOffset;

    /// Resolves a leaf predicate at [`Self::evaluation_point`].
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool;

    /// Returns the most recent firing time for an event, when known.
    fn last_event_firing(&self, event: &EventId) -> Option<VirtualTime> {
        let _ = event;
        None
    }

    /// Returns the virtual time where a timer fires, when armed and known.
    fn timer_fire_time(&self, timer: &TimerId) -> Option<VirtualTime> {
        let _ = timer;
        None
    }

    /// Returns the complete timer-fire map visible to `Timer` leaves.
    fn timer_fires(&self) -> BTreeMap<TimerId, VirtualTime> {
        BTreeMap::new()
    }

    /// Returns observable event-log entries visible at the evaluation point.
    fn observable_events(&self) -> &[ObservableEvent] {
        &[]
    }

    /// Returns scheduler-owned quiescence evidence for the evaluation point.
    fn scheduler_quiescence(&self) -> Option<&SchedulerQuiescence> {
        None
    }

    /// Returns the authoritative white-box opt-in policy for a node.
    fn white_box_policy_for_node(&self, node: &NodeId) -> Option<WhiteBoxPolicy> {
        let _ = node;
        None
    }

    /// Returns whether a `Once` predicate has already latched true.
    fn once_condition_is_latched(&self, condition: &Condition) -> bool;

    /// Records that a `Once` predicate has latched true.
    fn latch_once_condition(&mut self, condition: &Condition);

    /// Resolves an authored code point using host-side symbol metadata.
    fn resolve_code_point(&self, _node: &NodeId, point: &CodePoint) -> Option<ResolvedCodePoint> {
        match point {
            CodePoint::GuestAddress { address } => Some(ResolvedCodePoint::guest_address(*address)),
            CodePoint::Symbol { .. } => None,
        }
    }

    /// Resolves an authored memory place using host-side symbol metadata.
    fn resolve_mem_place(&self, _node: &NodeId, place: &MemPlace) -> Option<ResolvedMemPlace> {
        match place {
            MemPlace::PhysicalAddress { address, width } => {
                Some(ResolvedMemPlace::physical_address(*address, width.bytes()))
            }
            MemPlace::Register { name, width } => {
                Some(ResolvedMemPlace::register(name.clone(), width.bytes()))
            }
            MemPlace::VirtualAddress { .. } | MemPlace::Symbol { .. } => None,
        }
    }
}

pub(super) mod condition_evaluator_sealed {
    use std::fmt;

    use super::ObservableEvent;

    enum ObservedCollectionInner<'log, T, const N: usize> {
        Slice(&'log [T]),
        Chunked(&'log crate::chunked_vec::ChunkedVec<T, N>),
    }

    /// Borrowed view over either a contiguous slice or chunked vector of observed events.
    pub struct ObservedCollection<'log, T, const N: usize>(ObservedCollectionInner<'log, T, N>);

    impl<'log, T, const N: usize> ObservedCollection<'log, T, N> {
        pub(in crate::trigger) const fn from_slice(slice: &'log [T]) -> Self {
            Self(ObservedCollectionInner::Slice(slice))
        }

        pub(in crate::trigger) const fn from_chunked(
            chunked: &'log crate::chunked_vec::ChunkedVec<T, N>,
        ) -> Self {
            Self(ObservedCollectionInner::Chunked(chunked))
        }

        pub(in crate::trigger) fn len(self) -> usize {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => slice.len(),
                ObservedCollectionInner::Chunked(chunked) => chunked.len(),
            }
        }

        pub(in crate::trigger) fn iter(self) -> crate::chunked_vec::ChunkedVecIter<'log, T> {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => {
                    crate::chunked_vec::ChunkedVecIter::from_slice(slice)
                }
                ObservedCollectionInner::Chunked(chunked) => chunked.iter(),
            }
        }

        pub(in crate::trigger) fn iter_from(
            self,
            start: usize,
        ) -> crate::chunked_vec::ChunkedVecIter<'log, T> {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => {
                    let tail = slice.get(start..).unwrap_or(&[]);
                    crate::chunked_vec::ChunkedVecIter::from_slice(tail)
                }
                ObservedCollectionInner::Chunked(chunked) => chunked.iter_from(start),
            }
        }
    }

    impl<'log, T: Clone, const N: usize> ObservedCollection<'log, T, N> {
        pub(in crate::trigger) fn as_slice(self) -> &'log [T] {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => slice,
                ObservedCollectionInner::Chunked(chunked) => chunked.as_slice(),
            }
        }
    }

    impl<T, const N: usize> Clone for ObservedCollection<'_, T, N> {
        fn clone(&self) -> Self {
            *self
        }
    }

    impl<T, const N: usize> Copy for ObservedCollection<'_, T, N> {}

    impl<T, const N: usize> Clone for ObservedCollectionInner<'_, T, N> {
        fn clone(&self) -> Self {
            *self
        }
    }

    impl<T, const N: usize> Copy for ObservedCollectionInner<'_, T, N> {}

    impl<T: fmt::Debug, const N: usize> fmt::Debug for ObservedCollection<'_, T, N> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_list().entries(self.iter()).finish()
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq for ObservedCollection<'_, T, N> {
        fn eq(&self, other: &Self) -> bool {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }

    impl<T: Eq, const N: usize> Eq for ObservedCollection<'_, T, N> {}

    /// Internal sealing trait restricting [`super::ConditionEvaluatorInput`] implementations
    /// to checked prefix and view types owned by this crate.
    pub trait Sealed {
        /// Returns the borrowed observable-event collection for this evaluation input.
        fn observable_events_collection(&self) -> ObservedCollection<'_, ObservableEvent, 128> {
            ObservedCollection::from_slice(&[])
        }

        /// Returns the starting index of observable events at or after `at`.
        fn observable_events_at_start(&self, at: super::VirtualTime) -> usize {
            let _ = at;
            0
        }
    }
}

pub(super) use condition_evaluator_sealed::ObservedCollection;

/// Error returned when constructing a deterministic condition-evaluation prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionEvaluationError {
    /// A scheduler event-log prefix contained no entries.
    EmptyEventLogPrefix,
    /// A scheduler event-log entry does not continue the dense prefix sequence.
    NonPrefixEventLogSequence {
        /// Sequence number expected at this prefix offset.
        expected: u64,
        /// Sequence number carried by the entry.
        actual: u64,
    },
    /// A scheduler event-log entry's content hash does not match its material.
    InvalidEventLogEntryHash {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
    },
    /// A required black-box observation regressed relative to the previous one.
    OutOfOrderEventLogEntry {
        /// Sequence number carried by the previous black-box observation entry.
        previous_sequence: u64,
        /// Time of the previous black-box observation entry.
        previous_at: VirtualTime,
        /// Sequence number carried by the out-of-order black-box observation.
        sequence: u64,
        /// Time of the out-of-order black-box observation.
        event_at: VirtualTime,
    },
    /// An event-log entry occurs after the derived evaluation point.
    FutureEventLogEntry {
        /// Deterministic evaluation point.
        point: VirtualTime,
        /// Sequence number carried by the future entry.
        sequence: u64,
        /// Time of the future event-log entry.
        event_at: VirtualTime,
    },
    /// A required black-box observation was not logged as observational.
    InvalidBlackBoxObservationClass {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
        /// Required black-box surface kind reconstructed from the payload.
        kind: BlackBoxObservationKind,
        /// Class recorded by the event-log entry.
        class: SchedulerEventLogClass,
    },
    /// A required black-box observation's icount stamp does not match its payload.
    InvalidBlackBoxObservationStamp {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
        /// Required black-box surface kind reconstructed from the payload.
        kind: BlackBoxObservationKind,
        /// Expected icount stamp for the payload at this event-log time.
        expected: EventLogTickStamp,
        /// Icount stamp recorded by the event-log entry.
        actual: EventLogTickStamp,
    },
}

impl fmt::Display for ConditionEvaluationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyEventLogPrefix => write!(
                formatter,
                "scheduler event-log prefix must contain at least one entry"
            ),
            Self::NonPrefixEventLogSequence { expected, actual } => write!(
                formatter,
                "scheduler event-log prefix expected sequence {expected}, found {actual}"
            ),
            Self::InvalidEventLogEntryHash { sequence } => write!(
                formatter,
                "scheduler event-log entry {sequence} has an invalid content hash"
            ),
            Self::OutOfOrderEventLogEntry {
                previous_sequence,
                previous_at,
                sequence,
                event_at,
            } => write!(
                formatter,
                "black-box observation entry {sequence} at {} is before entry {previous_sequence} at {}",
                event_at.ticks, previous_at.ticks
            ),
            Self::FutureEventLogEntry {
                point,
                sequence,
                event_at,
            } => write!(
                formatter,
                "event-log entry {sequence} at {} is after evaluation point {}",
                event_at.ticks, point.ticks
            ),
            Self::InvalidBlackBoxObservationClass {
                sequence,
                kind,
                class,
            } => write!(
                formatter,
                "black-box observation {kind:?} at event-log entry {sequence} has class {class:?}"
            ),
            Self::InvalidBlackBoxObservationStamp {
                sequence,
                kind,
                expected,
                actual,
            } => write!(
                formatter,
                "black-box observation {kind:?} at event-log entry {sequence} has icount stamp {actual:?}, expected {expected:?}"
            ),
        }
    }
}

impl Error for ConditionEvaluationError {}

/// Tracks the contiguous tail of monotonic observable events at the latest timestamp.
///
/// When observable timestamps are non-decreasing (the normal scheduler order),
/// boundary predicates checking `event.at() == at` only scan from
/// `last_at_start` instead of scanning the entire historical log. Any
/// out-of-order timestamp disables the shortcut and falls back to index 0 so
/// predicate semantics remain exact in every case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ObservableTimeTailIndex {
    monotonic: bool,
    last_at: Option<VirtualTime>,
    last_at_start: usize,
}

impl ObservableTimeTailIndex {
    pub(super) const fn new() -> Self {
        Self {
            monotonic: true,
            last_at: None,
            last_at_start: 0,
        }
    }

    pub(super) fn record_event(&mut self, index: usize, at: VirtualTime) {
        if !self.monotonic {
            return;
        }
        match self.last_at {
            None => {
                self.last_at = Some(at);
                self.last_at_start = index;
            }
            Some(last) if at > last => {
                self.last_at = Some(at);
                self.last_at_start = index;
            }
            Some(last) if at == last => {}
            Some(_) => {
                self.monotonic = false;
                self.last_at_start = 0;
            }
        }
    }

    pub(super) const fn start_index_for_at(self, at: VirtualTime, total_len: usize) -> usize {
        if !self.monotonic {
            return 0;
        }
        match self.last_at {
            None => total_len,
            Some(last) if at.ticks > last.ticks => total_len,
            Some(last) if at.ticks == last.ticks => self.last_at_start,
            Some(_) => 0,
        }
    }
}

/// Observable event-log prefix visible at one deterministic evaluation point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionEventLogPrefix {
    pub(super) point: EventEvaluationPoint,
    pub(super) base_sequence: u64,
    pub(super) event_log_offset: EventLogOffset,
    pub(super) prefix_offsets: BTreeMap<u64, EventLogOffset>,
    pub(super) scheduler_entries: crate::chunked_vec::ChunkedVec<SchedulerEventLogEntry, 64>,
    last_black_box_observation: Option<(u64, VirtualTime)>,
    pub(super) observable_events: crate::chunked_vec::ChunkedVec<ObservableEvent, 128>,
    pub(super) observable_tail_index: ObservableTimeTailIndex,
    pub(super) black_box_observation_kinds: BTreeSet<BlackBoxObservationKind>,
    pub(super) event_firings: std::sync::Arc<BTreeMap<EventId, VirtualTime>>,
    pub(super) timer_fires: std::sync::Arc<BTreeMap<TimerId, VirtualTime>>,
    pub(super) ordering_facts: crate::chunked_vec::ChunkedVec<ObservedOrderingFact, 128>,
}

impl ConditionEventLogPrefix {
    /// Builds the run-start genesis prefix.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            point: EventEvaluationPoint::genesis(),
            base_sequence: 0,
            event_log_offset: EventLogOffset::default(),
            prefix_offsets: BTreeMap::new(),
            scheduler_entries: crate::chunked_vec::ChunkedVec::new(),
            last_black_box_observation: None,
            observable_events: crate::chunked_vec::ChunkedVec::new(),
            observable_tail_index: ObservableTimeTailIndex::new(),
            black_box_observation_kinds: BTreeSet::new(),
            event_firings: std::sync::Arc::new(BTreeMap::new()),
            timer_fires: std::sync::Arc::new(BTreeMap::new()),
            ordering_facts: crate::chunked_vec::ChunkedVec::new(),
        }
    }

    /// Builds a checked condition prefix from scheduler event-log entries.
    ///
    /// The evaluation point is derived from the final log entry: explicit
    /// scheduler evaluation-boundary payloads produce quantum or rendezvous
    /// points, while all other entries produce event-log-entry points. The
    /// observable prefix is likewise derived from `Observable` payloads rather
    /// than supplied by the caller.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError::EmptyEventLogPrefix`] when no
    /// scheduler entries are supplied,
    /// [`ConditionEvaluationError::NonPrefixEventLogSequence`] when the entries
    /// are not a dense prefix starting at zero,
    /// [`ConditionEvaluationError::InvalidEventLogEntryHash`] when any entry's
    /// content hash does not match its canonical material,
    /// [`ConditionEvaluationError::OutOfOrderEventLogEntry`] when required
    /// black-box observations are not ordered by event-log time,
    /// [`ConditionEvaluationError::FutureEventLogEntry`] when an entry occurs
    /// after the derived evaluation point, or a black-box observation error
    /// when a required surface observation is not observational or carries an
    /// invalid icount stamp.
    pub fn from_scheduler_event_log_entries(
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(entries, 0)
    }

    /// Builds a checked condition prefix from a scheduler event-log segment.
    ///
    /// This is the same validation path as
    /// [`Self::from_scheduler_event_log_entries`], but the dense sequence check
    /// starts at `base_sequence`. It is intended for live consumers that hold the
    /// prefix length separately and evaluate a newly emitted segment at its
    /// deterministic boundary.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as
    /// [`Self::from_scheduler_event_log_entries`], with sequence-prefix checks
    /// relative to `base_sequence`.
    pub fn from_scheduler_event_log_entries_with_base_sequence(
        entries: Vec<SchedulerEventLogEntry>,
        base_sequence: u64,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(entries, base_sequence)
    }

    /// Builds a checked condition prefix with an in-memory evaluation boundary.
    ///
    /// The supplied entries are treated as the canonical event-log prefix and the
    /// synthesized boundary is appended only for this evaluation pass. This lets
    /// live consumers evaluate scheduler-owned evidence for no-entry boundaries
    /// without mutating the canonical log.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as
    /// [`Self::from_scheduler_event_log_entries`] after appending the synthesized
    /// boundary entry.
    pub fn from_scheduler_event_log_entries_with_evaluation_boundary(
        mut entries: Vec<SchedulerEventLogEntry>,
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<Self, ConditionEvaluationError> {
        entries.push(SchedulerEventLogEntry::evaluation_boundary(
            sequence, at, kind,
        ));
        Self::from_scheduler_event_log_entries_with_base(entries, 0).map(|prefix| {
            prefix.with_event_log_offset(EventLogOffset::new(ContentHash::default(), 0, sequence))
        })
    }

    /// Builds an in-memory evaluation-boundary prefix.
    ///
    /// This creates a checked boundary point for consumers that need to evaluate
    /// scheduler-owned evidence, such as quiescence, even when the scheduler did
    /// not append a canonical event-log entry at that boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] if the synthesized boundary entry is
    /// not a valid dense prefix at `sequence`.
    pub fn from_evaluation_boundary(
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(
            vec![SchedulerEventLogEntry::evaluation_boundary(
                sequence, at, kind,
            )],
            sequence,
        )
        .map(|prefix| {
            prefix.with_event_log_offset(EventLogOffset::new(ContentHash::default(), 0, sequence))
        })
    }

    pub(crate) fn from_scheduler_event_log_entries_with_base(
        entries: Vec<SchedulerEventLogEntry>,
        base_sequence: u64,
    ) -> Result<Self, ConditionEvaluationError> {
        let mut prefix = Self::genesis().with_base_sequence(base_sequence);
        prefix.append_scheduler_entries(entries)?;
        Ok(prefix)
    }

    pub(crate) fn with_event_log_offset(mut self, event_log_offset: EventLogOffset) -> Self {
        self.event_log_offset = event_log_offset;
        self
    }

    pub(crate) fn with_base_sequence(mut self, base_sequence: u64) -> Self {
        self.base_sequence = base_sequence;
        self
    }

    pub(crate) fn with_prefix_offsets(
        mut self,
        prefix_offsets: BTreeMap<u64, EventLogOffset>,
    ) -> Self {
        self.prefix_offsets = prefix_offsets;
        self
    }

    pub(crate) fn with_point(mut self, point: EventEvaluationPoint) -> Self {
        self.point = point;
        self
    }

    pub(crate) fn with_facts_through_point(&self, point: EventEvaluationPoint) -> Option<Self> {
        let through = point.at().ticks;
        let entries = self
            .scheduler_entries
            .iter()
            .take_while(|entry| entry.at().ticks <= through)
            .cloned()
            .collect::<Vec<_>>();
        let prefix_len = u64::try_from(entries.len()).ok()?;
        if entries.is_empty() {
            let mut prefix = Self::genesis();
            if !self.prefix_offsets.is_empty() {
                let prefix_events = self.base_sequence.checked_add(prefix_len)?;
                prefix = prefix.with_event_log_offset(*self.prefix_offsets.get(&prefix_events)?);
            }
            return Some(
                prefix
                    .with_base_sequence(self.base_sequence)
                    .with_prefix_offsets(self.prefix_offsets.clone())
                    .with_point(point),
            );
        }
        let prefix_events = self.base_sequence.checked_add(prefix_len)?;
        let mut prefix =
            Self::from_scheduler_event_log_entries_with_base(entries, self.base_sequence).ok()?;
        if !self.prefix_offsets.is_empty() {
            prefix = prefix.with_event_log_offset(*self.prefix_offsets.get(&prefix_events)?);
        }
        Some(
            prefix
                .with_prefix_offsets(self.prefix_offsets.clone())
                .with_point(point),
        )
    }

    /// Returns the deterministic evaluation point this prefix is visible at.
    #[must_use]
    pub fn point(&self) -> EventEvaluationPoint {
        self.point
    }

    /// Returns the event-log prefix identity this condition prefix was derived from.
    #[must_use]
    pub fn event_log_offset(&self) -> EventLogOffset {
        self.event_log_offset
    }

    /// Returns observable event-log entries visible at [`Self::point`].
    #[must_use]
    pub fn observable_events(&self) -> &[ObservableEvent] {
        self.observable_events.as_slice()
    }

    /// Iterates over observable event-log entries without materializing a flat slice.
    pub(crate) fn observable_events_iter(
        &self,
    ) -> crate::chunked_vec::ChunkedVecIter<'_, ObservableEvent> {
        self.observable_events.iter()
    }

    /// Iterates over observable event-log entries starting at `start` in O(1) setup time.
    pub(crate) fn observable_events_iter_from(
        &self,
        start: usize,
    ) -> crate::chunked_vec::ChunkedVecIter<'_, ObservableEvent> {
        self.observable_events.iter_from(start)
    }

    /// Returns the number of observable events recorded in this prefix.
    pub(crate) const fn observable_events_len(&self) -> usize {
        self.observable_events.len()
    }

    /// Returns the number of scheduler entries recorded in this prefix.
    pub(crate) const fn scheduler_entries_len(&self) -> usize {
        self.scheduler_entries.len()
    }

    /// Returns the canonical content hash of the scheduler entry at `index`, if in bounds.
    pub(crate) fn scheduler_entry_hash_at(&self, index: usize) -> Option<ContentHash> {
        self.scheduler_entries
            .get(index)
            .map(SchedulerEventLogEntry::content_hash)
    }

    /// Returns the required black-box observation categories present in this prefix.
    #[must_use]
    pub fn black_box_observation_kinds(&self) -> &BTreeSet<BlackBoxObservationKind> {
        &self.black_box_observation_kinds
    }

    /// Returns cross-node ordering facts visible at [`Self::point`].
    #[must_use]
    pub fn ordering_facts(&self) -> &[ObservedOrderingFact] {
        self.ordering_facts.as_slice()
    }

    /// Returns a read-only observed-state view materialized from this checked prefix.
    #[must_use]
    pub fn observed_state(&self) -> ObservedState<'_> {
        ObservedState {
            point: self.point,
            event_log_offset: self.event_log_offset,
            observable_events: ObservedCollection::from_chunked(&self.observable_events),
            observable_tail_index: self.observable_tail_index,
            ordering_facts: ObservedCollection::from_chunked(&self.ordering_facts),
        }
    }
}

/// Read-only observable run state at one deterministic evaluation point.
///
/// The view is derived only from a checked scheduler event-log prefix. It
/// exposes black-box observable events plus explicit ordering facts;
/// raw scheduler entries, RNG draws, app-random draws, host-worker state, and
/// wall-clock data are not part of this API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedState<'log> {
    pub(super) point: EventEvaluationPoint,
    pub(super) event_log_offset: EventLogOffset,
    pub(super) observable_events: ObservedCollection<'log, ObservableEvent, 128>,
    pub(super) observable_tail_index: ObservableTimeTailIndex,
    pub(super) ordering_facts: ObservedCollection<'log, ObservedOrderingFact, 128>,
}

impl<'log> ObservedState<'log> {
    /// Returns the deterministic evaluation point for this view.
    #[must_use]
    pub fn point(self) -> EventEvaluationPoint {
        self.point
    }

    /// Returns the virtual time where this view is evaluated.
    #[must_use]
    pub fn at(self) -> VirtualTime {
        self.point.at()
    }

    /// Returns the event-log prefix identity backing this view.
    #[must_use]
    pub fn event_log_offset(self) -> EventLogOffset {
        self.event_log_offset
    }

    /// Returns black-box observable events in deterministic log order.
    #[must_use]
    pub fn observable_events(self) -> &'log [ObservableEvent] {
        self.observable_events.as_slice()
    }

    /// Iterates over black-box observable events in deterministic log order
    /// without materializing a contiguous slice.
    pub fn observable_events_iter(
        self,
    ) -> impl Iterator<Item = &'log ObservableEvent> + DoubleEndedIterator + ExactSizeIterator {
        self.observable_events.iter()
    }

    /// Returns scheduler ordering facts in deterministic log order.
    #[must_use]
    pub fn ordering_facts(self) -> &'log [ObservedOrderingFact] {
        self.ordering_facts.as_slice()
    }

    /// Iterates over scheduler ordering facts in deterministic log order
    /// without materializing a contiguous slice.
    pub fn ordering_facts_iter(
        self,
    ) -> impl Iterator<Item = &'log ObservedOrderingFact> + DoubleEndedIterator + ExactSizeIterator
    {
        self.ordering_facts.iter()
    }
}

/// Cross-node ordering information exposed to property predicates.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ObservedOrderingFact {
    /// A scheduled event was resolved at this prefix position.
    ResolvedHappening {
        /// Dense event-log sequence where the fact was recorded.
        sequence: u64,
        /// Virtual time of the event-log entry.
        at: VirtualTime,
        /// Deterministic scheduler key for the resolved event.
        key: ScheduledEventKey,
        /// Resolve class without payload-specific data.
        class: ScheduledEventResolveClass,
    },
    /// A total delivery order was chosen for one virtual time.
    DeliveryOrder {
        /// Dense event-log sequence where the fact was recorded.
        sequence: u64,
        /// Virtual time of the event-log entry.
        at: VirtualTime,
        /// Ordered event keys recorded by the delivery decision.
        order: Vec<EventKey>,
    },
}
