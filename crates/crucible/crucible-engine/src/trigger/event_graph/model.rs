//! Event-graph authoring model, evaluation points, and firing batches.

use super::error::EventGraphError;
use super::validation::{
    EventGraphTopology, ValidationContext, armed_timer_names, enabled_white_box_nodes,
    validate_action_references, validate_condition_references, validate_event_graph_dependencies,
};
use super::*;

/// Whether an event fires once or on each false-to-true trigger transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FirePolicy {
    /// Fire at most once, the first time the trigger is true.
    #[default]
    Once,
    /// Fire on every false-to-true trigger transition.
    Repeatable,
}

/// What an event does when it fires.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Action {
    /// Arm a named virtual-time timer.
    ArmTimer {
        /// Timer to arm.
        name: TimerId,
        /// Virtual duration from the firing point to the timer fire point.
        after: SimDuration,
    },
    /// Cancel a named timer.
    CancelTimer {
        /// Timer to cancel.
        name: TimerId,
    },
    /// Start a declared, baked node.
    StartNode {
        /// Node to schedule as started.
        node: NodeId,
    },
    /// Stop a declared node without removing it from the world.
    StopNode {
        /// Node to stop.
        node: NodeId,
    },
    /// Create a savepoint at the firing point.
    CreateSavepoint {
        /// Optional stable savepoint label.
        label: Option<String>,
    },
    /// Fork the temporal graph at the firing point.
    Fork {
        /// Optional stable fork label.
        label: Option<String>,
    },
    /// Declare the run passed.
    Pass,
    /// Declare the run failed.
    Fail {
        /// Stable failure reason.
        reason: String,
    },
    /// Append an observational diagnostic entry.
    Log {
        /// Diagnostic level.
        level: LogLevel,
        /// Stable diagnostic message.
        message: String,
    },
    /// Group multiple action payloads in declared order.
    Group(Vec<Action>),
}

impl Action {
    /// Builds an [`Action::ArmTimer`] action.
    #[must_use]
    pub fn arm_timer(name: TimerId, after: SimDuration) -> Self {
        Self::ArmTimer { name, after }
    }

    /// Builds an [`Action::CancelTimer`] action.
    #[must_use]
    pub fn cancel_timer(name: TimerId) -> Self {
        Self::CancelTimer { name }
    }

    /// Builds an [`Action::StartNode`] action.
    #[must_use]
    pub fn start_node(node: NodeId) -> Self {
        Self::StartNode { node }
    }

    /// Builds an [`Action::StopNode`] action.
    #[must_use]
    pub fn stop_node(node: NodeId) -> Self {
        Self::StopNode { node }
    }

    /// Builds an [`Action::CreateSavepoint`] action.
    #[must_use]
    pub fn create_savepoint(label: Option<String>) -> Self {
        Self::CreateSavepoint { label }
    }

    /// Builds an [`Action::Fork`] action.
    #[must_use]
    pub fn fork(label: Option<String>) -> Self {
        Self::Fork { label }
    }

    /// Builds an [`Action::Pass`] action.
    #[must_use]
    pub const fn pass() -> Self {
        Self::Pass
    }

    /// Builds an [`Action::Fail`] action.
    #[must_use]
    pub fn fail(reason: impl Into<String>) -> Self {
        Self::Fail {
            reason: reason.into(),
        }
    }

    /// Builds an [`Action::Log`] action.
    #[must_use]
    pub fn log(level: LogLevel, message: impl Into<String>) -> Self {
        Self::Log {
            level,
            message: message.into(),
        }
    }

    /// Builds an [`Action::Group`] action.
    #[must_use]
    pub fn group(actions: Vec<Action>) -> Self {
        Self::Group(actions)
    }
}

/// Diagnostic level for an [`Action::Log`] payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum LogLevel {
    /// Fine-grained diagnostic output.
    Debug,
    /// Informational diagnostic output.
    Info,
    /// Warning diagnostic output.
    Warn,
    /// Error diagnostic output.
    Error,
}

/// One node in the event graph.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Event {
    /// Stable, author-assigned event identity.
    pub id: EventId,
    /// Trigger predicate; `None` is an entrypoint fired at genesis.
    pub trigger: Option<Condition>,
    /// Action emitted when the trigger fires.
    pub action: Action,
    /// Firing policy for this event.
    pub policy: FirePolicy,
}

impl Event {
    /// Builds a fire-once event.
    #[must_use]
    pub fn once(id: EventId, trigger: Option<Condition>, action: Action) -> Self {
        Self {
            id,
            trigger,
            action,
            policy: FirePolicy::Once,
        }
    }

    /// Builds a repeatable event.
    #[must_use]
    pub fn repeatable(id: EventId, trigger: Option<Condition>, action: Action) -> Self {
        Self {
            id,
            trigger,
            action,
            policy: FirePolicy::Repeatable,
        }
    }
}

/// Code-first event-graph authoring surface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventGraphBuilder {
    events: Vec<Event>,
}

impl EventGraphBuilder {
    /// Starts declaring a new event.
    #[must_use]
    pub fn event(self, id: impl Into<String>) -> EventGraphEventBuilder {
        EventGraphEventBuilder {
            builder: self,
            id: EventId::from_name(id),
            trigger: None,
            policy: FirePolicy::Once,
        }
    }

    /// Adds an already-built event to the builder.
    #[must_use]
    pub fn push_event(mut self, event: Event) -> Self {
        self.events.push(event);
        self
    }

    /// Builds and validates the event graph with no world or assertion namespace.
    ///
    /// # Errors
    ///
    /// Returns the validation errors described by [`EventGraph::new`].
    pub fn build(self) -> Result<EventGraph, EventGraphError> {
        EventGraph::new(self.events)
    }

    /// Builds and validates the event graph with declared assertion ids.
    ///
    /// # Errors
    ///
    /// Returns the validation errors described by [`EventGraph::new_with_assertions`].
    pub fn build_with_assertions(
        self,
        assertions: impl IntoIterator<Item = AssertionId>,
    ) -> Result<EventGraph, EventGraphError> {
        EventGraph::new_with_assertions(self.events, assertions)
    }

    /// Builds and validates the event graph against a world namespace.
    ///
    /// # Errors
    ///
    /// Returns the validation errors described by [`EventGraph::new_for_world`].
    pub fn build_for_world(self, world: &World) -> Result<EventGraph, EventGraphError> {
        EventGraph::new_for_world(self.events, world)
    }

    /// Builds and validates the event graph against assertion and world namespaces.
    ///
    /// # Errors
    ///
    /// Returns the validation errors described by
    /// [`EventGraph::new_with_assertions_for_world`].
    pub fn build_with_assertions_for_world(
        self,
        assertions: impl IntoIterator<Item = AssertionId>,
        world: &World,
    ) -> Result<EventGraph, EventGraphError> {
        EventGraph::new_with_assertions_for_world(self.events, assertions, world)
    }
}

/// In-progress event declaration produced by [`EventGraphBuilder::event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventGraphEventBuilder {
    builder: EventGraphBuilder,
    id: EventId,
    trigger: Option<Condition>,
    policy: FirePolicy,
}

impl EventGraphEventBuilder {
    /// Sets the trigger condition for this event.
    #[must_use]
    pub fn when(mut self, condition: Condition) -> Self {
        self.trigger = Some(condition);
        self
    }

    /// Marks this event as an entrypoint fired at genesis.
    #[must_use]
    pub fn entrypoint(mut self) -> Self {
        self.trigger = None;
        self
    }

    /// Sets this event's fire policy.
    #[must_use]
    pub fn policy(mut self, policy: FirePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Marks this event as repeatable.
    #[must_use]
    pub fn repeatable(self) -> Self {
        self.policy(FirePolicy::Repeatable)
    }

    /// Marks this event as fire-once.
    #[must_use]
    pub fn once(self) -> Self {
        self.policy(FirePolicy::Once)
    }

    /// Finishes this event with its action and returns to the graph builder.
    #[must_use]
    pub fn action(mut self, action: Action) -> EventGraphBuilder {
        self.builder.events.push(Event {
            id: self.id,
            trigger: self.trigger,
            action,
            policy: self.policy,
        });
        self.builder
    }
}

/// Scenario control flow expressed as declared events.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EventGraph {
    events: Vec<Event>,
}

impl EventGraph {
    /// Starts code-first event-graph authoring.
    #[must_use]
    pub fn builder() -> EventGraphBuilder {
        EventGraphBuilder::default()
    }

    pub(crate) fn from_unchecked_events_for_model(events: Vec<Event>) -> Self {
        Self { events }
    }

    /// Builds an event graph with no declared assertion or white-box namespace.
    ///
    /// # Errors
    ///
    /// Returns [`EventGraphError::DuplicateEventId`] when two events carry the
    /// same stable id, [`EventGraphError::RepeatableEntrypoint`] when an
    /// entrypoint tries to use repeatable firing policy,
    /// [`EventGraphError::UnknownEventReference`] when an `After` predicate
    /// names no declared event, [`EventGraphError::UnknownTimerReference`] when
    /// a `Timer` predicate names no armable timer,
    /// [`EventGraphError::EmptyCompound`] when an `AllOf` or `AnyOf` predicate
    /// has no children, or [`EventGraphError::InvalidRegex`] when a console
    /// predicate has an invalid regex.
    ///
    /// This constructor has no world or assertion namespace, so it also returns
    /// [`EventGraphError::UnknownAssertionReference`] for assertion-state
    /// triggers, [`EventGraphError::GuestMarkerWithoutWhiteBoxOptIn`] for
    /// guest-marker triggers, [`EventGraphError::NodeReferenceRequiresWorld`]
    /// or [`EventGraphError::LinkReferenceRequiresWorld`] for topology-bearing
    /// references, and [`EventGraphError::NodeScheduleTargetRequiresWorld`] for
    /// `StartNode` or `StopNode`. It returns
    /// [`EventGraphError::NonRepeatableCycle`] for a hard dependency cycle among
    /// non-repeatable events, or
    /// [`EventGraphError::UnreachableEvent`] when an event cannot be reached
    /// from an entrypoint.
    pub fn new(events: Vec<Event>) -> Result<Self, EventGraphError> {
        Self::new_with_assertions_and_world(events, [], None)
    }

    /// Builds an event graph with declared assertion ids available to triggers.
    ///
    /// # Errors
    ///
    /// Returns the common event-id, trigger-reference, assertion-reference,
    /// compound, regex, fault-tag, cycle, and reachability errors described on
    /// [`Self::new`]. Because this constructor has no world namespace, it also
    /// returns [`EventGraphError::GuestMarkerWithoutWhiteBoxOptIn`] for
    /// guest-marker triggers, [`EventGraphError::NodeReferenceRequiresWorld`] or
    /// [`EventGraphError::LinkReferenceRequiresWorld`] for topology-bearing
    /// references, and [`EventGraphError::NodeScheduleTargetRequiresWorld`] when
    /// `StartNode` or `StopNode` is present.
    pub fn new_with_assertions(
        events: Vec<Event>,
        assertions: impl IntoIterator<Item = AssertionId>,
    ) -> Result<Self, EventGraphError> {
        Self::new_with_assertions_and_world(events, assertions, None)
    }

    /// Builds an event graph using white-box opt-in data from `world`.
    ///
    /// # Errors
    ///
    /// Returns the common event-id, trigger-reference, assertion-reference,
    /// compound, regex, fault-tag, cycle, and reachability errors described on
    /// [`Self::new`]. It also returns
    /// [`EventGraphError::GuestMarkerWithoutWhiteBoxOptIn`] when a guest-marker
    /// trigger is present but `world` has no white-box-enabled node,
    /// [`EventGraphError::UnknownNodeReference`] or
    /// [`EventGraphError::UnknownLinkReference`] for topology-bearing
    /// references outside `world`, [`EventGraphError::UndeclaredNodeScheduleTarget`]
    /// when `StartNode` or `StopNode` references a node outside `world`, or
    /// [`EventGraphError::UnbakedNodeScheduleTarget`] when that action references
    /// a declared node outside the world's bake set.
    pub fn new_for_world(events: Vec<Event>, world: &World) -> Result<Self, EventGraphError> {
        Self::new_with_assertions_and_world(events, [], Some(world))
    }

    /// Builds an event graph using assertion and white-box data from `world`.
    ///
    /// # Errors
    ///
    /// Returns the common event-id, trigger-reference, assertion-reference,
    /// compound, regex, fault-tag, cycle, and reachability errors described on
    /// [`Self::new`]. It also returns
    /// [`EventGraphError::GuestMarkerWithoutWhiteBoxOptIn`] when a guest-marker
    /// trigger is present but `world` has no white-box-enabled node,
    /// [`EventGraphError::UnknownNodeReference`] or
    /// [`EventGraphError::UnknownLinkReference`] for topology-bearing
    /// references outside `world`, [`EventGraphError::UndeclaredNodeScheduleTarget`]
    /// when `StartNode` or `StopNode` references a node outside `world`, or
    /// [`EventGraphError::UnbakedNodeScheduleTarget`] when that action references
    /// a declared node outside the world's bake set.
    pub fn new_with_assertions_for_world(
        events: Vec<Event>,
        assertions: impl IntoIterator<Item = AssertionId>,
        world: &World,
    ) -> Result<Self, EventGraphError> {
        Self::new_with_assertions_and_world(events, assertions, Some(world))
    }

    fn new_with_assertions_and_world(
        events: Vec<Event>,
        assertions: impl IntoIterator<Item = AssertionId>,
        world: Option<&World>,
    ) -> Result<Self, EventGraphError> {
        let assertion_ids = assertions.into_iter().collect::<BTreeSet<_>>();
        let white_box_nodes = world
            .map(enabled_white_box_nodes)
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>();
        let static_topology = world.map(World::static_topology);
        let topology = world.map(EventGraphTopology::from_world);
        let mut seen = BTreeSet::new();
        for event in &events {
            if !seen.insert(event.id.clone()) {
                return Err(EventGraphError::DuplicateEventId {
                    event: event.id.clone(),
                });
            }
            if event.trigger.is_none() && event.policy == FirePolicy::Repeatable {
                return Err(EventGraphError::RepeatableEntrypoint {
                    event: event.id.clone(),
                });
            }
        }
        let timer_names = armed_timer_names(&events);
        let context = ValidationContext {
            event_ids: &seen,
            timer_names: &timer_names,
            assertion_ids: &assertion_ids,
            white_box_nodes: &white_box_nodes,
            topology: topology.as_ref(),
        };
        for event in &events {
            if let Some(condition) = &event.trigger {
                validate_condition_references(event, condition, &context)?;
            }
            validate_action_references(event, &event.action, static_topology.as_ref())?;
        }
        validate_event_graph_dependencies(&events, &timer_names)?;
        Ok(Self { events })
    }

    /// Returns the events in declared deterministic order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Returns whether the graph contains no events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// A deterministic point where event triggers are evaluated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventEvaluationPoint {
    at: VirtualTime,
    kind: EventEvaluationKind,
}

impl EventEvaluationPoint {
    /// Returns the genesis evaluation point.
    #[must_use]
    pub const fn genesis() -> Self {
        Self {
            at: VirtualTime { ticks: 0 },
            kind: EventEvaluationKind::Genesis,
        }
    }

    /// Returns a deterministic event-log-entry boundary.
    #[must_use]
    pub(crate) const fn event_boundary(at: VirtualTime) -> Self {
        Self {
            at,
            kind: EventEvaluationKind::EventBoundary,
        }
    }

    /// Returns a deterministic event-log-entry boundary for `entry`.
    #[must_use]
    pub fn event_log_entry(entry: &SchedulerEventLogEntry) -> Self {
        match entry.payload() {
            SchedulerEventLogPayload::EvaluationBoundary(
                SchedulerEvaluationBoundaryKind::Quantum,
            ) => Self::quantum_boundary(entry.at()),
            SchedulerEventLogPayload::EvaluationBoundary(
                SchedulerEvaluationBoundaryKind::Rendezvous,
            ) => Self::rendezvous_boundary(entry.at()),
            _ => Self::event_boundary(entry.at()),
        }
    }

    /// Returns a deterministic quantum boundary.
    #[must_use]
    pub(crate) const fn quantum_boundary(at: VirtualTime) -> Self {
        Self {
            at,
            kind: EventEvaluationKind::QuantumBoundary,
        }
    }

    /// Returns a deterministic rendezvous boundary.
    #[must_use]
    pub(crate) const fn rendezvous_boundary(at: VirtualTime) -> Self {
        Self {
            at,
            kind: EventEvaluationKind::RendezvousBoundary,
        }
    }

    pub(crate) const fn assertion_deadline(at: VirtualTime) -> Self {
        Self {
            at,
            kind: EventEvaluationKind::AssertionDeadline,
        }
    }

    /// Returns the virtual time of the evaluation point.
    #[must_use]
    pub fn at(self) -> VirtualTime {
        self.at
    }

    /// Returns whether this is the genesis entrypoint evaluation.
    #[must_use]
    pub fn kind(self) -> EventEvaluationKind {
        self.kind
    }
}

/// Kind of deterministic evaluation point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventEvaluationKind {
    /// The run-start genesis point; entrypoint events fire here.
    Genesis,
    /// A deterministic boundary produced by an event-log entry.
    EventBoundary,
    /// A deterministic scheduler quantum boundary.
    QuantumBoundary,
    /// A deterministic scheduler rendezvous boundary.
    RendezvousBoundary,
    /// A synthetic assertion deadline point derived from pending obligations.
    AssertionDeadline,
}

/// One action fired by the event graph at an evaluation point.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EventFiring {
    event: EventId,
    at: VirtualTime,
    condition_summary: String,
    action: Action,
}

/// Ordered trigger firings computed by one deterministic evaluation pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EventFirings {
    point: EventEvaluationPoint,
    event_log_offset: EventLogOffset,
    timer_fires: BTreeMap<TimerId, VirtualTime>,
    firings: Vec<EventFiring>,
}

impl EventFirings {
    pub(crate) fn new(
        point: EventEvaluationPoint,
        event_log_offset: EventLogOffset,
        timer_fires: BTreeMap<TimerId, VirtualTime>,
        firings: Vec<EventFiring>,
    ) -> Self {
        Self {
            point,
            event_log_offset,
            timer_fires,
            firings,
        }
    }

    /// Returns the deterministic point where these firings were computed.
    #[must_use]
    pub fn point(&self) -> EventEvaluationPoint {
        self.point
    }

    /// Returns the event-log prefix identity where these firings were computed.
    #[must_use]
    pub fn event_log_offset(&self) -> EventLogOffset {
        self.event_log_offset
    }

    /// Returns the timer-fire map visible when these firings were computed.
    #[must_use]
    pub fn timer_fires(&self) -> &BTreeMap<TimerId, VirtualTime> {
        &self.timer_fires
    }

    /// Returns the number of firings in the ordered batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.firings.len()
    }

    /// Returns whether no trigger fired in this pass.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.firings.is_empty()
    }

    /// Returns the ordered firings as a read-only slice.
    #[must_use]
    pub fn as_slice(&self) -> &[EventFiring] {
        &self.firings
    }

    /// Iterates over the ordered firings.
    pub fn iter(&self) -> std::slice::Iter<'_, EventFiring> {
        self.firings.iter()
    }
}

impl Deref for EventFirings {
    type Target = [EventFiring];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl EventFiring {
    pub(super) fn new(
        event: EventId,
        at: VirtualTime,
        condition_summary: String,
        action: Action,
    ) -> Self {
        Self {
            event,
            at,
            condition_summary,
            action,
        }
    }

    /// Returns the event that fired.
    #[must_use]
    pub fn event(&self) -> &EventId {
        &self.event
    }

    /// Returns the virtual time where the event fired.
    #[must_use]
    pub fn at(&self) -> VirtualTime {
        self.at
    }

    /// Returns the action emitted by the event.
    #[must_use]
    pub fn action(&self) -> &Action {
        &self.action
    }

    /// Returns the stable condition summary recorded with the firing.
    #[must_use]
    pub fn condition_summary(&self) -> &str {
        &self.condition_summary
    }
}
