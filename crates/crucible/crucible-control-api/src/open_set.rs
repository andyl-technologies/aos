//! Open-set API payloads for command, event, and breakpoint data.
//!
//! The wire model keeps the transport envelope closed while leaving the payload
//! body open. A payload is a dotted `kind` string plus a typed attribute map:
//!
//! ```text
//! kind = "crucible.event.rng_draw"
//! attributes.stream_name = "scheduler"
//! attributes.value = uint(17)
//! ```
//!
//! Event payload kinds and attribute names are adapted directly from
//! [`crucible_engine::event_kind_catalog`]. Commands and breakpoint conditions use the
//! session command table and shared predicate vocabulary as their sources.

use std::collections::BTreeMap;
use std::fmt;

use crucible_engine::{
    Condition, EventAttributeValue, EventLevel, EventPayload, EventSource, Predicate,
    SchedulerEventLogClass, SchedulerEventLogEntry, event_kind_catalog, event_kind_catalog_entry,
};
use crucible_session::{
    BreakpointDisposition, BreakpointPolicy, BreakpointSpec, EventLogCursor, FormalOracleViolation,
    SessionCommandKind,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session_mapping::{
    API_COMMAND_MAPPINGS, api_command_for_session_command, session_command_for_api_command,
};
use crate::streaming::StreamingEventFrame;

/// Dotted namespace prefix for API command payload kinds.
pub const OPEN_SET_COMMAND_KIND_PREFIX: &str = "crucible.cmd.";
/// Dotted namespace prefix for API breakpoint-condition payload kinds.
pub const OPEN_SET_BREAKPOINT_KIND_PREFIX: &str = "crucible.bp.";
/// Dotted namespace prefix for API event payload kinds.
pub const OPEN_SET_EVENT_KIND_PREFIX: &str = "crucible.event.";
/// Open-set streaming event kind emitted when a formal oracle detects an
/// invariant violation.
///
/// Carried inside the closed [`StreamingEventFrame`] envelope so RPC ABI v8
/// clients that do not understand formal-oracle events continue to handle the
/// stream opaquely without breaking wire compatibility.
pub const FORMAL_VIOLATION_EVENT_KIND: &str = "crucible.event/formal-violation.v1";

/// Category names advertised by `Hello` for open-set payload discovery.
pub const OPEN_SET_CAPABILITY_CATEGORIES: &[&str] =
    &["crucible.cmd.*", "crucible.bp.*", "crucible.event.*"];

/// One open-set payload category carried by the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpenSetPayloadCategory {
    /// Session command payloads sent by a client.
    Command,
    /// Breakpoint predicate payloads sent by a client.
    Breakpoint,
    /// Event-log payloads received by a client.
    Event,
}

impl OpenSetPayloadCategory {
    /// Returns the dotted kind prefix for this category.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Command => OPEN_SET_COMMAND_KIND_PREFIX,
            Self::Breakpoint => OPEN_SET_BREAKPOINT_KIND_PREFIX,
            Self::Event => OPEN_SET_EVENT_KIND_PREFIX,
        }
    }

    /// Returns the category name used in diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Breakpoint => "breakpoint",
            Self::Event => "event",
        }
    }
}

impl fmt::Display for OpenSetPayloadCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// A typed scalar value inside an open-set attribute map.
#[derive(Clone, Debug, PartialEq)]
pub enum OpenSetAttributeValue {
    /// Boolean scalar.
    Bool(bool),
    /// Signed integer scalar.
    Int(i64),
    /// Unsigned integer scalar.
    Uint(u64),
    /// Wide unsigned integer scalar.
    Uint128(u128),
    /// Deterministic IEEE-754 `f64` bit pattern.
    Float64Bits(u64),
    /// UTF-8 string scalar.
    String(String),
    /// Raw byte scalar.
    Bytes(Vec<u8>),
}

impl OpenSetAttributeValue {
    /// Builds a deterministic floating-point scalar from an `f64`.
    #[must_use]
    pub const fn from_f64(value: f64) -> Self {
        Self::Float64Bits(value.to_bits())
    }

    /// Returns this scalar as an `f64` when it carries a floating-point value.
    #[must_use]
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float64Bits(bits) => Some(f64::from_bits(*bits)),
            Self::Bool(_)
            | Self::Int(_)
            | Self::Uint(_)
            | Self::Uint128(_)
            | Self::String(_)
            | Self::Bytes(_) => None,
        }
    }
}

impl From<&EventAttributeValue> for OpenSetAttributeValue {
    fn from(value: &EventAttributeValue) -> Self {
        match value {
            EventAttributeValue::Bool(value) => Self::Bool(*value),
            EventAttributeValue::U64(value) => Self::Uint(*value),
            EventAttributeValue::U128(value) => Self::Uint128(*value),
            EventAttributeValue::String(value) => Self::String(value.clone()),
            EventAttributeValue::Bytes(value) => Self::Bytes(value.clone()),
            EventAttributeValue::Node(value) => Self::String(value.name.clone()),
            EventAttributeValue::Event(value) => Self::String(value.name.clone()),
            EventAttributeValue::VirtualTime(value) => Self::Uint(value.ticks),
            EventAttributeValue::Icount(value) => Self::Uint(value.retired),
            EventAttributeValue::Level(value) => Self::String(event_level_label(*value).to_owned()),
        }
    }
}

/// Wire-facing open-set payload.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenSetPayload {
    /// Dotted open-set kind string.
    pub kind: String,
    /// Typed scalar attributes keyed by stable attribute name.
    pub attributes: BTreeMap<String, OpenSetAttributeValue>,
}

impl OpenSetPayload {
    /// Builds an open-set payload from a kind and typed attributes.
    #[must_use]
    pub fn new(
        kind: impl Into<String>,
        attributes: BTreeMap<String, OpenSetAttributeValue>,
    ) -> Self {
        Self {
            kind: kind.into(),
            attributes,
        }
    }

    /// Builds an open-set payload with no attributes.
    #[must_use]
    pub fn empty(kind: impl Into<String>) -> Self {
        Self::new(kind, BTreeMap::new())
    }

    /// Returns one typed attribute by name.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&OpenSetAttributeValue> {
        self.attributes.get(name)
    }
}

/// A known payload kind and its stable attribute names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSetKindSchema {
    /// Category that owns this kind.
    pub category: OpenSetPayloadCategory,
    /// Dotted kind string.
    pub kind: String,
    /// Attribute names accepted or emitted for this kind.
    pub attributes: Vec<String>,
}

impl OpenSetKindSchema {
    /// Returns whether this schema allows `attribute`.
    #[must_use]
    pub fn allows_attribute(&self, attribute: &str) -> bool {
        self.attributes.iter().any(|candidate| {
            candidate == attribute
                || candidate
                    .strip_suffix(".*")
                    .is_some_and(|prefix| attribute.starts_with(prefix))
        })
    }
}

/// Capability catalog advertised by the current API implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSetCapabilities {
    /// Command kinds accepted by the session command surface.
    pub commands: Vec<OpenSetKindSchema>,
    /// Breakpoint predicate kinds accepted by breakpoint commands.
    pub breakpoints: Vec<OpenSetKindSchema>,
    /// Event payload kinds emitted by the unified event log.
    pub event_payloads: Vec<OpenSetKindSchema>,
}

impl OpenSetCapabilities {
    /// Builds the current capability catalog from the existing engine catalogs.
    #[must_use]
    pub fn current() -> Self {
        Self {
            commands: API_COMMAND_MAPPINGS
                .iter()
                .map(|mapping| command_schema(mapping.command_name))
                .collect(),
            breakpoints: BREAKPOINT_KIND_TEMPLATES
                .iter()
                .map(|template| template.schema(OpenSetPayloadCategory::Breakpoint))
                .collect(),
            event_payloads: event_kind_catalog()
                .iter()
                .map(|entry| OpenSetKindSchema {
                    category: OpenSetPayloadCategory::Event,
                    kind: open_set_kind(OpenSetPayloadCategory::Event, entry.kind()),
                    attributes: entry
                        .attributes()
                        .iter()
                        .map(|attribute| (*attribute).to_owned())
                        .collect(),
                })
                .collect(),
        }
    }

    /// Returns the schemas for one payload category.
    #[must_use]
    pub fn schemas(&self, category: OpenSetPayloadCategory) -> &[OpenSetKindSchema] {
        match category {
            OpenSetPayloadCategory::Command => &self.commands,
            OpenSetPayloadCategory::Breakpoint => &self.breakpoints,
            OpenSetPayloadCategory::Event => &self.event_payloads,
        }
    }

    /// Returns whether a category advertises `kind`.
    #[must_use]
    pub fn supports_kind(&self, category: OpenSetPayloadCategory, kind: &str) -> bool {
        self.schema_for(category, kind).is_some()
    }

    /// Returns the schema for `kind` in `category`.
    #[must_use]
    pub fn schema_for(
        &self,
        category: OpenSetPayloadCategory,
        kind: &str,
    ) -> Option<&OpenSetKindSchema> {
        self.schemas(category)
            .iter()
            .find(|schema| schema.kind == kind)
    }
}

/// Returns the current open-set capability catalog.
#[must_use]
pub fn current_open_set_capabilities() -> OpenSetCapabilities {
    OpenSetCapabilities::current()
}

/// Returns the dotted API command kind for one session command kind.
#[must_use]
pub fn open_set_command_kind(command: SessionCommandKind) -> Option<String> {
    api_command_for_session_command(command)
        .map(|mapping| open_set_kind(OpenSetPayloadCategory::Command, mapping.command_name))
}

/// Returns the session command kind for one dotted API command kind.
#[must_use]
pub fn session_command_for_open_set_command_kind(kind: &str) -> Option<SessionCommandKind> {
    kind.strip_prefix(OPEN_SET_COMMAND_KIND_PREFIX)
        .filter(|local_kind| !local_kind.is_empty())
        .and_then(session_command_for_api_command)
}

/// Returns the dotted API breakpoint kind for one shared predicate.
#[must_use]
pub fn open_set_breakpoint_kind(condition: &Condition) -> &'static str {
    match condition {
        Predicate::At { .. } => "crucible.bp.at",
        Predicate::After { .. } => "crucible.bp.after",
        Predicate::Timer { .. } => "crucible.bp.timer",
        Predicate::NetworkMatch { .. } => "crucible.bp.network-match",
        Predicate::ConsoleMatch { .. } => "crucible.bp.console-match",
        Predicate::CoveragePoint { .. } => "crucible.bp.coverage-point",
        Predicate::MemoryPredicate { .. } => "crucible.bp.memory-predicate",
        Predicate::IoPattern { .. } => "crucible.bp.io-pattern",
        Predicate::NodeState { .. } => "crucible.bp.node-state",
        Predicate::AssertionState { .. } => "crucible.bp.assertion-state",
        Predicate::Quiescent => "crucible.bp.quiescent",
        Predicate::Named { .. } => "crucible.bp.named",
        Predicate::GuestMarker { .. } => "crucible.bp.guest-marker",
        Predicate::AllOf { .. } => "crucible.bp.all-of",
        Predicate::AnyOf { .. } => "crucible.bp.any-of",
        Predicate::Once { .. } => "crucible.bp.once",
        Predicate::Not { .. } => "crucible.bp.not",
    }
}

/// Builds the API breakpoint payload for a breakpoint command.
#[must_use]
pub fn open_set_payload_for_breakpoint(spec: &BreakpointSpec) -> OpenSetPayload {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        String::from("predicate"),
        OpenSetAttributeValue::String(spec.predicate.canonical_summary()),
    );
    attributes.insert(
        String::from("policy"),
        OpenSetAttributeValue::String(breakpoint_policy_label(spec.policy).to_owned()),
    );
    attributes.insert(
        String::from("disposition"),
        OpenSetAttributeValue::String(breakpoint_disposition_label(&spec.disposition).to_owned()),
    );
    OpenSetPayload::new(open_set_breakpoint_kind(&spec.predicate), attributes)
}

/// Builds an API event payload from an event-log payload.
#[must_use]
pub fn open_set_payload_from_event_payload(payload: &EventPayload) -> OpenSetPayload {
    let attributes = payload
        .attributes()
        .iter()
        .map(|(name, value)| (name.clone(), OpenSetAttributeValue::from(value)))
        .collect();
    OpenSetPayload::new(
        open_set_kind(OpenSetPayloadCategory::Event, payload.kind()),
        attributes,
    )
}

/// Event-log time coordinate carried by API event envelopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSetEventTime {
    /// Scheduler virtual-time ticks.
    pub virtual_time_ticks: u64,
    /// Exact event tick, including any time-only advance from the raw counter.
    pub stamp_tick: u64,
    /// Independently observed retired instruction count, when available.
    pub stamp_retired: Option<u64>,
    /// Node whose exact tick was stamped, when node-local.
    pub stamp_node: Option<String>,
}

/// Closed event source carried next to an open event payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenSetEventSource {
    /// Scenario-defined temporal event or fault.
    Scenario {
        /// Event graph id that produced the entry.
        event: String,
    },
    /// Scheduler, temporal graph, fault subsystem, or assertion engine.
    Engine,
    /// VM node or deterministic I/O sub-node.
    Node {
        /// Scenario node that originated the entry.
        node: String,
    },
    /// Guest-observed marker or black-box guest signal.
    Guest {
        /// Scenario node whose guest produced the entry.
        node: String,
    },
    /// Control-plane command.
    Command {
        /// Session-local command correlation id.
        command_id: u64,
    },
}

/// Event-log entry shape delivered by API streams.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenSetEventEnvelope {
    /// Dense event-log sequence number.
    pub sequence: u64,
    /// Event-log time coordinate.
    pub at: OpenSetEventTime,
    /// Closed event-log source.
    pub source: OpenSetEventSource,
    /// Display verbosity level.
    pub level: EventLevel,
    /// Whether the entry is observational instead of causal.
    pub observational: bool,
    /// Open-set event payload.
    pub payload: OpenSetPayload,
}

/// Converts one scheduler event-log entry into its API event envelope.
#[must_use]
pub fn open_set_event_envelope_from_entry(entry: &SchedulerEventLogEntry) -> OpenSetEventEnvelope {
    let time = entry.time();
    OpenSetEventEnvelope {
        sequence: entry.sequence(),
        at: OpenSetEventTime {
            virtual_time_ticks: time.virtual_time.ticks,
            stamp_tick: time.stamp.tick.ticks,
            stamp_retired: time.stamp.retired.map(|icount| icount.retired),
            stamp_node: time.stamp.node.as_ref().map(|node| node.name.clone()),
        },
        source: open_set_event_source(entry.source()),
        level: entry.level(),
        observational: entry.class() == SchedulerEventLogClass::Observational,
        payload: open_set_payload_from_event_payload(entry.event_payload()),
    }
}

/// Event payload received by a client.
#[derive(Clone, Debug, PartialEq)]
pub enum ReceivedOpenSetEventPayload {
    /// Payload kind is known in the current event-log catalog.
    Known(OpenSetPayload),
    /// Payload kind is unknown and must be carried opaquely.
    Opaque(OpenSetPayload),
}

impl ReceivedOpenSetEventPayload {
    /// Returns the carried open-set payload.
    #[must_use]
    pub const fn payload(&self) -> &OpenSetPayload {
        match self {
            Self::Known(payload) | Self::Opaque(payload) => payload,
        }
    }

    /// Returns whether this payload was unknown to the current client.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self, Self::Opaque(_))
    }
}

/// Classifies a received event payload without rejecting unknown event kinds.
#[must_use]
pub fn receive_open_set_event_payload(payload: OpenSetPayload) -> ReceivedOpenSetEventPayload {
    match catalog_event_kind_from_wire(&payload.kind) {
        Some(kind) if event_kind_catalog_entry(kind).is_some() => {
            ReceivedOpenSetEventPayload::Known(payload)
        }
        Some(_) | None => ReceivedOpenSetEventPayload::Opaque(payload),
    }
}

/// Error returned when validating an open-set payload being sent to the server.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum OpenSetPayloadError {
    /// The payload kind is not advertised in the category's capability set.
    #[error("{category} payload kind `{kind}` is not supported")]
    UnsupportedKind {
        /// Category in which the kind was looked up.
        category: OpenSetPayloadCategory,
        /// Unsupported kind string.
        kind: String,
    },
    /// A supported kind carried malformed arguments.
    #[error("{category} payload `{kind}` has invalid argument `{argument}`: {reason}")]
    InvalidArgument {
        /// Category in which validation failed.
        category: OpenSetPayloadCategory,
        /// Payload kind being validated.
        kind: String,
        /// Argument or field name that failed validation.
        argument: String,
        /// Human-readable validation reason.
        reason: String,
    },
}

/// Validates an open-set payload before sending it to the server.
///
/// Unknown command, fault, and breakpoint kinds are reported as
/// [`OpenSetPayloadError::UnsupportedKind`]. Known kinds with undeclared
/// attributes are reported as [`OpenSetPayloadError::InvalidArgument`].
///
/// # Errors
///
/// Returns [`OpenSetPayloadError`] when the kind is not advertised for
/// `category`, when the kind is not a dotted API kind, or when an attribute is
/// not declared by that kind's schema.
pub fn validate_open_set_send_payload(
    category: OpenSetPayloadCategory,
    payload: &OpenSetPayload,
) -> Result<(), OpenSetPayloadError> {
    let Some(local_kind) = payload.kind.strip_prefix(category.prefix()) else {
        return Err(OpenSetPayloadError::UnsupportedKind {
            category,
            kind: payload.kind.clone(),
        });
    };
    if local_kind.is_empty() {
        return Err(OpenSetPayloadError::InvalidArgument {
            category,
            kind: payload.kind.clone(),
            argument: String::from("kind"),
            reason: String::from("kind suffix is empty"),
        });
    }

    let capabilities = current_open_set_capabilities();
    let Some(schema) = capabilities.schema_for(category, &payload.kind) else {
        return Err(OpenSetPayloadError::UnsupportedKind {
            category,
            kind: payload.kind.clone(),
        });
    };

    for attribute in payload.attributes.keys() {
        if !schema.allows_attribute(attribute) {
            return Err(OpenSetPayloadError::InvalidArgument {
                category,
                kind: payload.kind.clone(),
                argument: attribute.clone(),
                reason: String::from("attribute is not declared for this kind"),
            });
        }
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenSetKindTemplate {
    local_kind: &'static str,
    attributes: &'static [&'static str],
}

impl OpenSetKindTemplate {
    fn schema(self, category: OpenSetPayloadCategory) -> OpenSetKindSchema {
        OpenSetKindSchema {
            category,
            kind: open_set_kind(category, self.local_kind),
            attributes: self
                .attributes
                .iter()
                .map(|attribute| (*attribute).to_owned())
                .collect(),
        }
    }
}

const BREAKPOINT_KIND_TEMPLATES: &[OpenSetKindTemplate] = &[
    OpenSetKindTemplate {
        local_kind: "at",
        attributes: &["virtual_time_ticks", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "after",
        attributes: &[
            "duration_ticks",
            "event",
            "predicate",
            "policy",
            "disposition",
        ],
    },
    OpenSetKindTemplate {
        local_kind: "timer",
        attributes: &["timer", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "network-match",
        attributes: &[
            "link",
            "frame_predicate",
            "predicate",
            "policy",
            "disposition",
        ],
    },
    OpenSetKindTemplate {
        local_kind: "console-match",
        attributes: &["node", "regex", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "coverage-point",
        attributes: &["node", "point", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "memory-predicate",
        attributes: &[
            "node",
            "place",
            "cmp",
            "value",
            "predicate",
            "policy",
            "disposition",
        ],
    },
    OpenSetKindTemplate {
        local_kind: "io-pattern",
        attributes: &["node", "io_kind", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "node-state",
        attributes: &["node", "state", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "assertion-state",
        attributes: &["assertion", "state", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "quiescent",
        attributes: &["predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "named",
        attributes: &["name", "nodes", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "guest-marker",
        attributes: &["marker", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "all-of",
        attributes: &["predicates", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "any-of",
        attributes: &["predicates", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "once",
        attributes: &["inner", "predicate", "policy", "disposition"],
    },
    OpenSetKindTemplate {
        local_kind: "not",
        attributes: &["inner", "predicate", "policy", "disposition"],
    },
];

fn open_set_kind(category: OpenSetPayloadCategory, local_kind: &str) -> String {
    format!("{}{local_kind}", category.prefix())
}

fn command_schema(command_name: &str) -> OpenSetKindSchema {
    OpenSetKindSchema {
        category: OpenSetPayloadCategory::Command,
        kind: open_set_kind(OpenSetPayloadCategory::Command, command_name),
        attributes: command_attributes(command_name)
            .iter()
            .map(|attribute| (*attribute).to_owned())
            .collect(),
    }
}

fn command_attributes(command_name: &str) -> &'static [&'static str] {
    match command_name {
        "start" | "continue" | "pause" | "step-quantum" | "step-event" | "step-assertion"
        | "step-timer" | "stop" | "exhaust-budget" => &[],
        "step-duration" => &["duration_ticks"],
        "set-breakpoint" => &["predicate_kind", "predicate", "policy", "disposition"],
        "remove-breakpoint" => &["id"],
        "create-savepoint" => &["label"],
        "fork" => &["from"],
        "query" => &["query"],
        "attach-gdb" => &["node", "listen"],
        "debug-goto" => &["target"],
        "debug-reverse-step" => &["grain"],
        "debug-reverse-continue" => &["predicate_kind", "predicate"],
        "debug-fork-non-canonical" => &["evidence"],
        _ => &["extension"],
    }
}

fn catalog_event_kind_from_wire(kind: &str) -> Option<&str> {
    kind.strip_prefix(OPEN_SET_EVENT_KIND_PREFIX)
        .filter(|local_kind| !local_kind.is_empty())
}

fn open_set_event_source(source: &EventSource) -> OpenSetEventSource {
    match source {
        EventSource::Scenario { event } => OpenSetEventSource::Scenario {
            event: event.name.clone(),
        },
        EventSource::Engine => OpenSetEventSource::Engine,
        EventSource::Node { node } => OpenSetEventSource::Node {
            node: node.name.clone(),
        },
        EventSource::Guest { node } => OpenSetEventSource::Guest {
            node: node.name.clone(),
        },
        EventSource::Command { command_id } => OpenSetEventSource::Command {
            command_id: *command_id,
        },
    }
}

fn event_level_label(level: EventLevel) -> &'static str {
    match level {
        EventLevel::Trace => "trace",
        EventLevel::Debug => "debug",
        EventLevel::Info => "info",
        EventLevel::Warn => "warn",
        EventLevel::Error => "error",
    }
}

fn breakpoint_policy_label(policy: BreakpointPolicy) -> &'static str {
    match policy {
        BreakpointPolicy::OneShot => "one-shot",
        BreakpointPolicy::Repeatable => "repeatable",
    }
}

fn breakpoint_disposition_label(disposition: &BreakpointDisposition) -> &'static str {
    match disposition {
        BreakpointDisposition::Suspend => "suspend",
        BreakpointDisposition::Trace => "trace",
        BreakpointDisposition::Action(_) => "action",
    }
}

/// Typed open-set event payload for [`FORMAL_VIOLATION_EVENT_KIND`].
///
/// Mirrors [`FormalOracleViolation`] into the open-set attribute map carried by
/// [`StreamingEventFrame`] while preserving RPC ABI v8 backward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalViolationEventPayload {
    /// Stable identifier of the formal oracle that detected the violation.
    pub oracle_id: String,
    /// Content digest of the formal oracle binary or specification revision.
    pub oracle_digest: String,
    /// Zero-slip scheduler quantum index at which the violation fired.
    pub quantum_index: u64,
    /// Oracle trace step index at which the violation fired.
    pub step_index: u64,
    /// Formal model or state machine name reporting the violation.
    pub machine: String,
    /// Name of the violated invariant.
    pub invariant: String,
    /// Name of the failed guard or refusal reason tag.
    pub failed_guard: String,
    /// Human- or machine-readable explanation returned by the oracle.
    pub reason: String,
    /// Causal event sequence numbers implicated by the violation.
    #[serde(default)]
    pub causal_event_seqs: Vec<u64>,
    /// Post-step oracle state snapshot reported alongside the refusal.
    #[serde(default)]
    pub state: serde_json::Value,
}

impl From<&FormalOracleViolation> for FormalViolationEventPayload {
    fn from(value: &FormalOracleViolation) -> Self {
        Self {
            oracle_id: value.oracle_id.clone(),
            oracle_digest: value.oracle_digest.clone(),
            quantum_index: value.quantum_index,
            step_index: value.step_index,
            machine: value.machine.clone(),
            invariant: value.invariant.clone(),
            failed_guard: value.failed_guard.clone(),
            reason: value.reason.clone(),
            causal_event_seqs: value.causal_event_seqs.clone(),
            state: value.state.clone(),
        }
    }
}

impl From<FormalOracleViolation> for FormalViolationEventPayload {
    fn from(value: FormalOracleViolation) -> Self {
        Self {
            oracle_id: value.oracle_id,
            oracle_digest: value.oracle_digest,
            quantum_index: value.quantum_index,
            step_index: value.step_index,
            machine: value.machine,
            invariant: value.invariant,
            failed_guard: value.failed_guard,
            reason: value.reason,
            causal_event_seqs: value.causal_event_seqs,
            state: value.state,
        }
    }
}

impl FormalViolationEventPayload {
    /// Encodes this formal violation into a wire-facing [`OpenSetPayload`]
    /// tagged with [`FORMAL_VIOLATION_EVENT_KIND`].
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serializing `causal_event_seqs` or
    /// `state` to compact JSON fails.
    pub fn to_open_set_payload(&self) -> Result<OpenSetPayload, serde_json::Error> {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            String::from("oracle_id"),
            OpenSetAttributeValue::String(self.oracle_id.clone()),
        );
        attributes.insert(
            String::from("oracle_digest"),
            OpenSetAttributeValue::String(self.oracle_digest.clone()),
        );
        attributes.insert(
            String::from("quantum_index"),
            OpenSetAttributeValue::Uint(self.quantum_index),
        );
        attributes.insert(
            String::from("step_index"),
            OpenSetAttributeValue::Uint(self.step_index),
        );
        attributes.insert(
            String::from("machine"),
            OpenSetAttributeValue::String(self.machine.clone()),
        );
        attributes.insert(
            String::from("invariant"),
            OpenSetAttributeValue::String(self.invariant.clone()),
        );
        attributes.insert(
            String::from("failed_guard"),
            OpenSetAttributeValue::String(self.failed_guard.clone()),
        );
        attributes.insert(
            String::from("reason"),
            OpenSetAttributeValue::String(self.reason.clone()),
        );
        attributes.insert(
            String::from("causal_event_seqs_json"),
            OpenSetAttributeValue::String(serde_json::to_string(&self.causal_event_seqs)?),
        );
        attributes.insert(
            String::from("state_json"),
            OpenSetAttributeValue::String(serde_json::to_string(&self.state)?),
        );
        Ok(OpenSetPayload::new(FORMAL_VIOLATION_EVENT_KIND, attributes))
    }

    /// Decodes a [`FormalViolationEventPayload`] from an [`OpenSetPayload`].
    ///
    /// # Errors
    ///
    /// Returns [`OpenSetPayloadError::UnsupportedKind`] if `payload.kind` is
    /// not [`FORMAL_VIOLATION_EVENT_KIND`], or
    /// [`OpenSetPayloadError::InvalidArgument`] if any required attribute is
    /// missing or has the wrong scalar type/JSON format.
    pub fn from_open_set_payload(payload: &OpenSetPayload) -> Result<Self, OpenSetPayloadError> {
        if payload.kind != FORMAL_VIOLATION_EVENT_KIND {
            return Err(OpenSetPayloadError::UnsupportedKind {
                category: OpenSetPayloadCategory::Event,
                kind: payload.kind.clone(),
            });
        }

        let oracle_id = required_string_attribute(payload, "oracle_id")?;
        let oracle_digest = required_string_attribute(payload, "oracle_digest")?;
        let quantum_index = required_u64_attribute(payload, "quantum_index")?;
        let step_index = required_u64_attribute(payload, "step_index")?;
        let machine = required_string_attribute(payload, "machine")?;
        let invariant = required_string_attribute(payload, "invariant")?;
        let failed_guard = required_string_attribute(payload, "failed_guard")?;
        let reason = required_string_attribute(payload, "reason")?;

        let causal_event_seqs = match payload.attribute("causal_event_seqs_json") {
            Some(OpenSetAttributeValue::String(raw)) => serde_json::from_str::<Vec<u64>>(raw)
                .map_err(|error| invalid_formal_violation_arg("causal_event_seqs_json", error))?,
            Some(_) => {
                return Err(invalid_formal_violation_arg(
                    "causal_event_seqs_json",
                    "expected UTF-8 string attribute",
                ));
            }
            None => Vec::new(),
        };

        let state = match payload.attribute("state_json") {
            Some(OpenSetAttributeValue::String(raw)) => {
                serde_json::from_str::<serde_json::Value>(raw)
                    .map_err(|error| invalid_formal_violation_arg("state_json", error))?
            }
            Some(_) => {
                return Err(invalid_formal_violation_arg(
                    "state_json",
                    "expected UTF-8 string attribute",
                ));
            }
            None => serde_json::Value::Null,
        };

        Ok(Self {
            oracle_id,
            oracle_digest,
            quantum_index,
            step_index,
            machine,
            invariant,
            failed_guard,
            reason,
            causal_event_seqs,
            state,
        })
    }
}

/// Constructs an open-set [`StreamingEventFrame`] carrying a
/// [`FormalViolationEventPayload`] under [`FORMAL_VIOLATION_EVENT_KIND`].
///
/// The emitted frame is marked observational so formal-oracle checks never
/// perturb canonical replay logs and remain compatible with RPC ABI v8 clients.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if serializing embedded JSON fields fails.
pub fn formal_violation_streaming_event_frame(
    generation: u64,
    cursor: EventLogCursor,
    next_cursor: EventLogCursor,
    sequence: u64,
    at: OpenSetEventTime,
    violation: &FormalViolationEventPayload,
) -> Result<StreamingEventFrame, serde_json::Error> {
    let payload = violation.to_open_set_payload()?;
    Ok(StreamingEventFrame {
        generation,
        cursor,
        next_cursor,
        event: OpenSetEventEnvelope {
            sequence,
            at,
            source: OpenSetEventSource::Engine,
            level: EventLevel::Error,
            observational: true,
            payload,
        },
    })
}

/// Parses a [`StreamingEventFrame`] as a [`FormalViolationEventPayload`] when
/// its open-set kind equals [`FORMAL_VIOLATION_EVENT_KIND`].
///
/// Returns `Ok(None)` for frames of any other open-set kind.
///
/// # Errors
///
/// Returns [`OpenSetPayloadError::InvalidArgument`] if the frame's kind is
/// [`FORMAL_VIOLATION_EVENT_KIND`] but its attributes are incomplete or malformed.
pub fn parse_formal_violation_streaming_event_frame(
    frame: &StreamingEventFrame,
) -> Result<Option<FormalViolationEventPayload>, OpenSetPayloadError> {
    if frame.event.payload.kind != FORMAL_VIOLATION_EVENT_KIND {
        return Ok(None);
    }
    FormalViolationEventPayload::from_open_set_payload(&frame.event.payload).map(Some)
}

fn required_string_attribute(
    payload: &OpenSetPayload,
    name: &str,
) -> Result<String, OpenSetPayloadError> {
    match payload.attribute(name) {
        Some(OpenSetAttributeValue::String(value)) => Ok(value.clone()),
        Some(_) => Err(invalid_formal_violation_arg(
            name,
            "expected UTF-8 string attribute",
        )),
        None => Err(invalid_formal_violation_arg(
            name,
            "missing required attribute",
        )),
    }
}

fn required_u64_attribute(
    payload: &OpenSetPayload,
    name: &str,
) -> Result<u64, OpenSetPayloadError> {
    match payload.attribute(name) {
        Some(OpenSetAttributeValue::Uint(value)) => Ok(*value),
        Some(_) => Err(invalid_formal_violation_arg(
            name,
            "expected unsigned integer attribute",
        )),
        None => Err(invalid_formal_violation_arg(
            name,
            "missing required attribute",
        )),
    }
}

fn invalid_formal_violation_arg(argument: &str, reason: impl fmt::Display) -> OpenSetPayloadError {
    OpenSetPayloadError::InvalidArgument {
        category: OpenSetPayloadCategory::Event,
        kind: String::from(FORMAL_VIOLATION_EVENT_KIND),
        argument: argument.to_owned(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod formal_violation_tests {
    use std::error::Error;

    use super::*;

    #[test]
    fn formal_violation_streaming_event_frame_roundtrips_and_stays_rpc_v8_opaque()
    -> Result<(), Box<dyn Error>> {
        let violation = FormalViolationEventPayload {
            oracle_id: String::from("crucible-workload/spatial-pacing"),
            oracle_digest: String::from("blake3:0123456789abcdef"),
            quantum_index: 9,
            step_index: 42,
            machine: String::from("spatial-pacing"),
            invariant: String::from("bdp_pacing_bound"),
            failed_guard: String::from("in_flight_exceeds_bdp"),
            reason: String::from("in_flight_exceeds_bdp"),
            causal_event_seqs: vec![39, 40, 42],
            state: serde_json::json!({ "in_flight_bytes": 4096, "bdp_bytes": 1024 }),
        };

        let frame = formal_violation_streaming_event_frame(
            1,
            EventLogCursor::new(10),
            EventLogCursor::new(11),
            10,
            OpenSetEventTime {
                virtual_time_ticks: 90_000,
                stamp_tick: 90_000,
                stamp_retired: Some(1800),
                stamp_node: Some(String::from("sat-tx")),
            },
            &violation,
        )?;

        assert_eq!(frame.event.payload.kind, FORMAL_VIOLATION_EVENT_KIND);
        assert!(frame.event.observational);
        assert_eq!(frame.event.level, EventLevel::Error);

        // Older RPC ABI v8 clients classify the open-set event opaquely without failing.
        let received = receive_open_set_event_payload(frame.event.payload.clone());
        assert!(received.is_opaque());

        let parsed = parse_formal_violation_streaming_event_frame(&frame)?;
        assert_eq!(parsed, Some(violation));

        // Non-formal frames return Ok(None).
        let other_frame = StreamingEventFrame {
            event: OpenSetEventEnvelope {
                payload: OpenSetPayload::empty("crucible.event.rng_draw"),
                ..frame.event.clone()
            },
            ..frame.clone()
        };
        assert_eq!(
            parse_formal_violation_streaming_event_frame(&other_frame)?,
            None
        );

        // Missing required fields fail closed.
        let mut corrupt = frame;
        corrupt.event.payload.attributes.remove("failed_guard");
        assert!(matches!(
            parse_formal_violation_streaming_event_frame(&corrupt),
            Err(OpenSetPayloadError::InvalidArgument { argument, .. })
                if argument == "failed_guard"
        ));
        Ok(())
    }
}
