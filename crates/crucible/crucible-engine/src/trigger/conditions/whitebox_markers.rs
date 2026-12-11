//! White-box guest measurement, semantic marker, and assertion marker payloads.

use super::*;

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

fn guest_assertion_kind_from_whitebox_flavor(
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
