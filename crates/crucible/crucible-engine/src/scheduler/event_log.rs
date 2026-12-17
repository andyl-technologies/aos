//! Quantum-loop contracts plus canonical scheduler event-log storage and projections.

use super::*;
use crate::{DebugCoordinate, RuntimeState};
use crucible_campaign::ChoiceDiscovery;
use crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord;

mod backend_loop;
mod observation_append;
mod projection_material;
mod projections;
mod quantum_loop;
mod store;

#[cfg(test)]
pub(super) use backend_loop::sort_pending_observations;
pub use backend_loop::{
    BackendNetworkOutputInterceptor, BackendNetworkSettlement, BackendQuantumLoop,
    FailedCapNegotiation, FailedDispatchResolution, FailedInputResolution, HeldHostStopKind,
    HeldHostStopWitness, NoopBackendNetworkOutputInterceptor,
};
pub(super) use backend_loop::{HeldDeliveryCeiling, HeldRunLineage, LineageContext};
pub use projections::*;
pub use quantum_loop::*;
pub use store::EventLog;

/// Exact logical event tick and optional physical retirement witness.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EventLogTickStamp {
    /// Node to which the event applies, when node-local.
    pub node: Option<NodeId>,
    /// Exact logical tick, including any idle-time jump bias.
    pub tick: SimInstant,
    /// Raw retired count when independently observed by the backend.
    pub retired: Option<Icount>,
}

/// Virtual-time coordinate enriched with an exact tick and optional raw witness.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EventLogTime {
    /// Scheduler virtual time at which the entry occurred.
    pub virtual_time: VirtualTime,
    /// Node-local exact tick and independently observed retired count, if any.
    pub stamp: EventLogTickStamp,
}

impl EventLogTime {
    /// Builds a time coordinate at the exact scheduler boundary.
    #[must_use]
    pub const fn from_virtual_time(virtual_time: VirtualTime) -> Self {
        Self {
            virtual_time,
            stamp: EventLogTickStamp {
                node: None,
                tick: SimInstant {
                    ticks: virtual_time.ticks,
                },
                retired: None,
            },
        }
    }

    /// Adds an independently observed per-node retired count.
    #[must_use]
    pub fn with_icount(mut self, node: NodeId, icount: Icount) -> Self {
        self.stamp = EventLogTickStamp {
            node: Some(node),
            tick: SimInstant {
                ticks: self.virtual_time.ticks,
            },
            retired: Some(icount),
        };
        self
    }
}

/// Closed origin set for unified event-log entries.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EventSource {
    /// A scenario-defined temporal event or fault.
    Scenario {
        /// Stable event-graph id that produced the entry.
        event: EventId,
    },
    /// The scheduler, temporal graph, fault subsystem, or assertion engine.
    Engine,
    /// A VM node or deterministic I/O sub-node.
    Node {
        /// Scenario node that originated the entry.
        node: NodeId,
    },
    /// Guest-observed marker or black-box guest signal.
    Guest {
        /// Scenario node whose guest produced the entry.
        node: NodeId,
    },
    /// A control-plane command and its client correlation id.
    Command {
        /// Session-local command correlation id.
        command_id: u64,
    },
}

/// Display verbosity for an event-log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EventLevel {
    /// Highest-frequency internal state.
    Trace,
    /// Routine diagnostic detail.
    Debug,
    /// User-meaningful state change.
    Info,
    /// Unusual but non-fatal condition.
    Warn,
    /// Failure or assertion violation.
    Error,
}

/// Typed value carried by an open-set event payload attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EventAttributeValue {
    /// Boolean attribute.
    Bool(bool),
    /// Unsigned integer attribute.
    U64(u64),
    /// Wide unsigned integer attribute.
    U128(u128),
    /// Stable string attribute.
    String(String),
    /// Raw byte attribute.
    Bytes(Vec<u8>),
    /// Scenario node identifier attribute.
    Node(NodeId),
    /// Event-graph identifier attribute.
    Event(EventId),
    /// Virtual-time attribute.
    VirtualTime(VirtualTime),
    /// Retired-instruction count attribute.
    Icount(Icount),
    /// Display-level attribute.
    Level(EventLevel),
}

/// Open-set event payload read by observability projections.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EventPayload {
    pub(super) kind: String,
    pub(super) attributes: BTreeMap<String, EventAttributeValue>,
}

impl EventPayload {
    /// Builds an open-set payload with typed named attributes.
    #[must_use]
    pub fn new(kind: impl Into<String>, attributes: BTreeMap<String, EventAttributeValue>) -> Self {
        Self {
            kind: kind.into(),
            attributes,
        }
    }

    /// Builds the diagnostic escape-hatch payload.
    #[must_use]
    pub fn diagnostic(
        name: impl Into<String>,
        mut details: BTreeMap<String, EventAttributeValue>,
    ) -> Self {
        details.insert(
            String::from("name"),
            EventAttributeValue::String(name.into()),
        );
        Self::new("diagnostic", details)
    }

    /// Returns the open-set payload kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Returns all typed attributes keyed by name.
    #[must_use]
    pub fn attributes(&self) -> &BTreeMap<String, EventAttributeValue> {
        &self.attributes
    }

    /// Returns one typed attribute by name.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&EventAttributeValue> {
        self.attributes.get(name)
    }

    /// Returns a string attribute by name.
    #[must_use]
    pub fn string(&self, name: &str) -> Option<&str> {
        match self.attribute(name) {
            Some(EventAttributeValue::String(value)) => Some(value),
            _ => None,
        }
    }

    /// Returns a boolean attribute by name.
    #[must_use]
    pub fn bool(&self, name: &str) -> Option<bool> {
        match self.attribute(name) {
            Some(EventAttributeValue::Bool(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns an unsigned integer attribute by name.
    #[must_use]
    pub fn u64(&self, name: &str) -> Option<u64> {
        match self.attribute(name) {
            Some(EventAttributeValue::U64(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns a wide unsigned integer attribute by name.
    #[must_use]
    pub fn u128(&self, name: &str) -> Option<u128> {
        match self.attribute(name) {
            Some(EventAttributeValue::U128(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns a byte-string attribute by name.
    #[must_use]
    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        match self.attribute(name) {
            Some(EventAttributeValue::Bytes(value)) => Some(value),
            _ => None,
        }
    }

    /// Returns a node-id attribute by name.
    #[must_use]
    pub fn node(&self, name: &str) -> Option<&NodeId> {
        match self.attribute(name) {
            Some(EventAttributeValue::Node(value)) => Some(value),
            _ => None,
        }
    }

    /// Returns an event-id attribute by name.
    #[must_use]
    pub fn event(&self, name: &str) -> Option<&EventId> {
        match self.attribute(name) {
            Some(EventAttributeValue::Event(value)) => Some(value),
            _ => None,
        }
    }

    /// Returns a virtual-time attribute by name.
    #[must_use]
    pub fn virtual_time(&self, name: &str) -> Option<VirtualTime> {
        match self.attribute(name) {
            Some(EventAttributeValue::VirtualTime(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns an icount attribute by name.
    #[must_use]
    pub fn icount(&self, name: &str) -> Option<Icount> {
        match self.attribute(name) {
            Some(EventAttributeValue::Icount(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns a display-level attribute by name.
    #[must_use]
    pub fn level(&self, name: &str) -> Option<EventLevel> {
        match self.attribute(name) {
            Some(EventAttributeValue::Level(value)) => Some(*value),
            _ => None,
        }
    }
}

/// Typed modeled network-drop record for the causal `message_dropped` event.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct NetworkMessageDrop {
    /// Virtual-time coordinate at which the network model dropped the frame.
    pub at: VirtualTime,
    /// Source node that emitted the frame.
    pub from: NodeId,
    /// Destination node that would have received the frame.
    pub to: NodeId,
    /// Canonical modeled link on which the frame was dropped.
    pub link: LinkId,
    /// Stable drop-cause label (for example `network-availability` or `modeled-loss`).
    pub reason: String,
}

/// One scheduler-emitted entry in the unified event log.
#[derive(Clone)]
pub struct SchedulerEventLogEntry {
    pub(super) inner: std::sync::Arc<SchedulerEventLogEntryInner>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename = "SchedulerEventLogEntry")]
pub(super) struct SchedulerEventLogEntryInner {
    /// Dense per-run sequence number assigned by the scheduler append path.
    pub(super) sequence: u64,
    /// Virtual-time coordinate, optionally enriched with per-node icount.
    pub(super) at: EventLogTime,
    /// Closed source that identifies where the entry originated.
    pub(super) source: EventSource,
    /// Display verbosity, orthogonal to determinism class.
    pub(super) level: EventLevel,
    /// Causal-vs-observational class recorded by the typed append path.
    pub(super) class: SchedulerEventLogClass,
    /// Open-set payload kind and typed named attributes.
    pub(super) event_payload: EventPayload,
    /// Typed payload carried by the event-log entry.
    pub(super) payload: SchedulerEventLogPayload,
    /// Content address of this entry's canonical material.
    pub(super) content_hash: ContentHash,
    pub(super) provenance: SchedulerEventLogEntryProvenance,
}

impl PartialEq for SchedulerEventLogEntry {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.inner, &other.inner) || *self.inner == *other.inner
    }
}

impl Eq for SchedulerEventLogEntry {}

impl std::hash::Hash for SchedulerEventLogEntry {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl fmt::Debug for SchedulerEventLogEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchedulerEventLogEntry")
            .field("sequence", &self.inner.sequence)
            .field("at", &self.inner.at)
            .field("source", &self.inner.source)
            .field("level", &self.inner.level)
            .field("class", &self.inner.class)
            .field("event_payload", &self.inner.event_payload)
            .field("payload", &self.inner.payload)
            .field("content_hash", &self.inner.content_hash)
            .field("provenance", &self.inner.provenance)
            .finish()
    }
}

impl serde::Serialize for SchedulerEventLogEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.inner.as_ref().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for SchedulerEventLogEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        SchedulerEventLogEntryInner::deserialize(deserializer).map(|inner| Self {
            inner: std::sync::Arc::new(inner),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(super) struct SchedulerEventLogEntryProvenance;

impl SchedulerEventLogEntry {
    /// Reconstructs one retained open-set event for offline evidence checking.
    ///
    /// This adapter accepts only event kinds whose causal/observational class
    /// matches the current catalog. The generic diagnostic payload preserves
    /// the exact open-set kind and attributes used by failure triage without
    /// granting the caller access to scheduler append ownership.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when the retained event
    /// kind is unknown or its class disagrees with the catalog.
    pub fn from_retained_open_event(
        sequence: u64,
        at: EventLogTime,
        source: EventSource,
        level: EventLevel,
        class: SchedulerEventLogClass,
        event_payload: EventPayload,
    ) -> Result<Self, SchedulerError> {
        let diagnostic = EventDiagnosticPayload::new(
            event_payload.kind().to_owned(),
            level,
            event_payload.attributes().clone(),
        );
        let entry = scheduler_event_log_entry_with_material(
            sequence,
            at,
            source,
            level,
            class,
            event_payload,
            SchedulerEventLogPayload::Diagnostic(diagnostic),
        );
        if !entry.class_matches_catalog() {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "retained event `{}` has an unknown or mismatched event class",
                    entry.event_payload().kind()
                ),
            });
        }
        Ok(entry)
    }

    /// Builds the scheduler-owned causal marker for an exhausted execution budget.
    ///
    /// The marker deliberately records only the stable budget domain. Numeric
    /// limits and observed counters belong in timeout report evidence and do not
    /// perturb the causal signature.
    #[must_use]
    pub fn execution_budget_exhausted(
        sequence: u64,
        at: VirtualTime,
        budget_kind: impl Into<String>,
    ) -> Self {
        Self::execution_budget_exhausted_with_time(
            sequence,
            EventLogTime::from_virtual_time(at),
            budget_kind,
        )
    }

    /// Builds an execution-budget marker with its exact retained coordinate.
    #[must_use]
    pub fn execution_budget_exhausted_with_time(
        sequence: u64,
        at: EventLogTime,
        budget_kind: impl Into<String>,
    ) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            String::from("budget_kind"),
            EventAttributeValue::String(budget_kind.into()),
        );
        let diagnostic = EventDiagnosticPayload::new(
            "execution_budget_exhausted",
            EventLevel::Error,
            attributes.clone(),
        );
        scheduler_event_log_entry_with_material(
            sequence,
            at,
            EventSource::Engine,
            EventLevel::Error,
            SchedulerEventLogClass::Causal,
            EventPayload::new("execution_budget_exhausted", attributes),
            SchedulerEventLogPayload::Diagnostic(diagnostic),
        )
    }

    /// Builds a scheduler-owned assertion-state observation for deterministic
    /// test-double loops.
    ///
    /// Callers must pass the next dense per-run event-log sequence number for
    /// the segment they are constructing. This constructor is for trusted
    /// scheduler loop implementations that already own event-log offset
    /// accounting; it must not be used to rewrite replayed logs or bypass
    /// replay-oracle validation.
    #[must_use]
    pub fn assertion_state_observation(
        sequence: u64,
        at: VirtualTime,
        name: AssertionId,
        state: AssertionPhase,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionStateChanged {
                name,
                state,
            }),
        )
    }

    /// Builds a scheduler-owned assertion-state observation with an exact
    /// retained event-log coordinate.
    #[must_use]
    pub fn assertion_state_observation_with_time(
        sequence: u64,
        at: EventLogTime,
        name: AssertionId,
        state: AssertionPhase,
    ) -> Self {
        let entry = Self::assertion_state_observation(sequence, at.virtual_time, name, state);
        let inner = std::sync::Arc::unwrap_or_clone(entry.inner);
        scheduler_event_log_entry_with_material(
            sequence,
            at,
            inner.source,
            inner.level,
            inner.class,
            inner.event_payload,
            inner.payload,
        )
    }

    /// Builds a scheduler-owned guest-marker observation for deterministic
    /// test-double loops.
    ///
    /// Callers must pass the next dense per-run event-log sequence number for
    /// the segment they are constructing. This constructor is for trusted
    /// scheduler loop implementations that already own event-log offset
    /// accounting; it must not be used to rewrite replayed logs or bypass
    /// replay-oracle validation.
    #[must_use]
    pub fn guest_marker_observation(
        sequence: u64,
        retired_icount: Icount,
        node: NodeId,
        marker: MarkerId,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            VirtualTime {
                ticks: retired_icount.retired,
            },
            SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMarker {
                retired_icount,
                node,
                marker,
            }),
        )
    }

    /// Builds a scheduler-owned typed guest-measurement observation.
    ///
    /// Callers must pass the next dense per-run event-log sequence number for
    /// a message already decoded through the bounded white-box protocol. This
    /// constructor is for trusted scheduler loop and conformance-test
    /// implementations; campaign sealing still validates the exact scenario
    /// measurement contract before retaining an observation.
    #[must_use]
    pub fn guest_measurement_observation(
        sequence: u64,
        retired_icount: Icount,
        node: NodeId,
        event: GuestMeasurementEvent,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            VirtualTime {
                ticks: retired_icount.retired,
            },
            SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMeasurement {
                retired_icount,
                node,
                event,
            }),
        )
    }

    /// Builds a scheduler-owned typed semantic-marker observation.
    ///
    /// Callers must pass the next dense per-run event-log sequence number for
    /// a marker already decoded through the bounded white-box protocol. This
    /// constructor is for trusted scheduler loop and conformance-test
    /// implementations; campaign sealing still validates the exact scenario
    /// marker and instance contract before retaining an observation.
    #[must_use]
    pub fn guest_semantic_marker_observation(
        sequence: u64,
        retired_icount: Icount,
        node: NodeId,
        marker: String,
        instance: String,
        details: Vec<GuestSemanticMarkerDetail>,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            VirtualTime {
                ticks: retired_icount.retired,
            },
            SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestSemanticMarker {
                retired_icount,
                node,
                marker,
                instance,
                details,
            }),
        )
    }

    /// Builds an observable condition entry as if appended by scheduler EMIT.
    #[cfg(any(debug_assertions, feature = "test-support"))]
    #[must_use]
    pub(crate) fn observable(
        sequence: u64,
        at: VirtualTime,
        payload: ObservableEventPayload,
    ) -> Self {
        scheduler_event_log_entry(sequence, at, SchedulerEventLogPayload::Observable(payload))
    }

    /// Builds a deterministic condition-evaluation boundary entry.
    #[must_use]
    pub(crate) fn evaluation_boundary(
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::EvaluationBoundary(kind),
        )
    }

    /// Builds the observational steering entry for one host-computed assertion
    /// proximity distance.
    #[must_use]
    pub fn assertion_proximity(
        sequence: u64,
        at: VirtualTime,
        proximity: &crate::HostAssertionProximity,
    ) -> Self {
        scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionProximity {
                assertion: proximity.assertion.clone(),
                quantifier: proximity.quantifier,
                distance: proximity.distance,
                node: None,
            }),
        )
    }

    /// Builds an observational diagnostic entry as if appended by scheduler EMIT.
    #[must_use]
    pub fn diagnostic(sequence: u64, at: VirtualTime, diagnostic: EventDiagnosticPayload) -> Self {
        scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::Diagnostic(diagnostic),
        )
    }

    /// Builds a causal catalog `fork` marker with debug-specific attributes.
    #[must_use]
    pub(crate) fn fork_marker(
        sequence: u64,
        at: VirtualTime,
        from_checkpoint_id: ContentHash,
        schedule_delta: ContentHash,
        mut attributes: BTreeMap<String, EventAttributeValue>,
    ) -> Self {
        attributes.insert(
            String::from("from_checkpoint_id"),
            EventAttributeValue::String(from_checkpoint_id.to_hex()),
        );
        attributes.insert(
            String::from("schedule_delta"),
            EventAttributeValue::String(schedule_delta.to_hex()),
        );
        scheduler_event_log_entry_with_class(
            sequence,
            at,
            SchedulerEventLogClass::Causal,
            EventPayload::new("fork", attributes.clone()),
            SchedulerEventLogPayload::Diagnostic(EventDiagnosticPayload::new(
                "debug.non_canonical_fork",
                EventLevel::Info,
                attributes,
            )),
        )
    }

    /// Builds a causal catalog `message_dropped` entry for a modeled network drop.
    #[must_use]
    pub fn message_dropped(sequence: u64, drop: &NetworkMessageDrop) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            String::from("from"),
            EventAttributeValue::Node(drop.from.clone()),
        );
        attributes.insert(
            String::from("link"),
            EventAttributeValue::String(drop.link.name.clone()),
        );
        attributes.insert(
            String::from("reason"),
            EventAttributeValue::String(drop.reason.clone()),
        );
        attributes.insert(
            String::from("to"),
            EventAttributeValue::Node(drop.to.clone()),
        );
        scheduler_event_log_entry_with_class(
            sequence,
            drop.at,
            SchedulerEventLogClass::Causal,
            EventPayload::new("message_dropped", attributes.clone()),
            SchedulerEventLogPayload::Diagnostic(EventDiagnosticPayload::new(
                "message_dropped",
                EventLevel::Debug,
                attributes,
            )),
        )
    }

    /// Returns the dense event-log sequence number assigned by scheduler EMIT.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.inner.sequence
    }

    /// Returns the virtual-time coordinate at which the entry occurred.
    #[must_use]
    pub fn at(&self) -> VirtualTime {
        self.inner.at.virtual_time
    }

    /// Returns the full event-log time coordinate.
    #[must_use]
    pub fn time(&self) -> &EventLogTime {
        &self.inner.at
    }

    /// Returns the closed event source.
    #[must_use]
    pub fn source(&self) -> &EventSource {
        &self.inner.source
    }

    /// Returns the display verbosity level.
    #[must_use]
    pub fn level(&self) -> EventLevel {
        self.inner.level
    }

    /// Returns the open-set payload view for projection consumers.
    #[must_use]
    pub fn event_payload(&self) -> &EventPayload {
        &self.inner.event_payload
    }

    /// Returns the causal-vs-observational class recorded for this entry.
    #[must_use]
    pub fn class(&self) -> SchedulerEventLogClass {
        self.inner.class
    }

    /// Returns the typed payload carried by this event-log entry.
    #[must_use]
    pub fn payload(&self) -> &SchedulerEventLogPayload {
        &self.inner.payload
    }

    /// Returns the content address of this entry's canonical material.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.inner.content_hash
    }

    /// Returns the byte length of this entry's canonical identity material.
    ///
    /// This length provides a deterministic, conservative work unit for
    /// consumers that retain scheduler entries across multiple quanta. It
    /// includes variable-sized payload material but excludes container
    /// allocation overhead.
    #[must_use]
    pub fn canonical_material_len(&self) -> usize {
        scheduler_event_log_entry_material(
            self.inner.sequence,
            &self.inner.at,
            &self.inner.source,
            self.inner.level,
            self.inner.class,
            &self.inner.event_payload,
            &self.inner.payload,
        )
        .len()
    }

    /// Returns whether this entry's content hash matches its canonical material.
    #[must_use]
    pub fn has_valid_content_hash(&self) -> bool {
        if !self.class_matches_catalog() {
            return false;
        }
        self.inner.content_hash
            == ContentHash::from_canonical_material(
                "crucible.scheduler.event-log.entry.v5",
                &scheduler_event_log_entry_material(
                    self.inner.sequence,
                    &self.inner.at,
                    &self.inner.source,
                    self.inner.level,
                    self.inner.class,
                    &self.inner.event_payload,
                    &self.inner.payload,
                ),
            )
    }

    /// Returns whether the recorded class matches the event-kind catalog.
    #[must_use]
    pub fn class_matches_catalog(&self) -> bool {
        match event_kind_catalog_class(&self.inner.event_payload) {
            Some(class) => self.inner.class == class,
            None => false,
        }
    }

    #[cfg(any(debug_assertions, feature = "test-support"))]
    pub(crate) fn with_content_hash_for_test(mut self, content_hash: ContentHash) -> Self {
        std::sync::Arc::make_mut(&mut self.inner).content_hash = content_hash;
        self
    }

    #[cfg(any(test, debug_assertions, feature = "test-support"))]
    pub(crate) fn with_payload_for_test(
        sequence: u64,
        at: VirtualTime,
        payload: SchedulerEventLogPayload,
    ) -> Self {
        scheduler_event_log_entry(sequence, at, payload)
    }

    #[cfg(any(debug_assertions, feature = "test-support"))]
    pub(crate) fn with_open_payload_for_test(
        sequence: u64,
        at: VirtualTime,
        class: SchedulerEventLogClass,
        event_payload: EventPayload,
        payload: SchedulerEventLogPayload,
    ) -> Self {
        scheduler_event_log_entry_with_class(sequence, at, class, event_payload, payload)
    }

    #[cfg(any(debug_assertions, feature = "test-support"))]
    pub(crate) fn with_time_for_test(self, at: EventLogTime) -> Self {
        let inner = std::sync::Arc::unwrap_or_clone(self.inner);
        scheduler_event_log_entry_with_material(
            inner.sequence,
            at,
            inner.source,
            inner.level,
            inner.class,
            inner.event_payload,
            inner.payload,
        )
    }
}
