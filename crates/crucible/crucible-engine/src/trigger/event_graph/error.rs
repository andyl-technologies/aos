//! Validation error types for event-graph admission.

use super::validation::world_device_kind_name;
use super::*;

/// Event graph construction errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventGraphError {
    /// Two events declared the same stable id.
    DuplicateEventId {
        /// Duplicated event id.
        event: EventId,
    },
    /// An entrypoint attempted to fire more than once.
    RepeatableEntrypoint {
        /// Invalid entrypoint event id.
        event: EventId,
    },
    /// An `After` predicate references no declared event.
    UnknownEventReference {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced event id.
        reference: EventId,
    },
    /// A `Timer` predicate references no timer that can be armed.
    UnknownTimerReference {
        /// Event containing the invalid timer reference.
        event: EventId,
        /// Referenced timer id.
        timer: TimerId,
    },
    /// An `AssertionState` predicate references no declared assertion.
    UnknownAssertionReference {
        /// Event containing the invalid assertion reference.
        event: EventId,
        /// Referenced assertion id.
        assertion: AssertionId,
    },
    /// An `AllOf` or `AnyOf` predicate has no children.
    EmptyCompound {
        /// Event containing the empty compound.
        event: EventId,
        /// Stable compound predicate kind.
        kind: &'static str,
    },
    /// A `GuestMarker` trigger was used without any white-box-enabled node.
    GuestMarkerWithoutWhiteBoxOptIn {
        /// Event containing the guest-marker trigger.
        event: EventId,
        /// Referenced guest marker.
        marker: MarkerId,
    },
    /// A topology-bearing node reference was used without a world.
    NodeReferenceRequiresWorld {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced node id.
        node: NodeId,
    },
    /// A topology-bearing link reference was used without a world.
    LinkReferenceRequiresWorld {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced link id.
        link: LinkId,
    },
    /// A topology-bearing node reference names no world participant.
    UnknownNodeReference {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced node id.
        node: NodeId,
    },
    /// A topology-bearing link reference names no world link.
    UnknownLinkReference {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced link id.
        link: LinkId,
    },
    /// A topology-bearing device reference names no declared world device.
    UnknownDeviceReference {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced device id.
        device: DeviceId,
    },
    /// A taxonomy fault targets a declared device from the wrong I/O family.
    DeviceKindMismatch {
        /// Event containing the invalid reference.
        event: EventId,
        /// Referenced device id.
        device: DeviceId,
        /// Device family required by the taxonomy fault.
        expected: WorldDeviceKind,
        /// Device family declared by the world.
        actual: WorldDeviceKind,
    },
    /// A `StartNode` or `StopNode` action was used without a world.
    NodeScheduleTargetRequiresWorld {
        /// Event containing the invalid action.
        event: EventId,
        /// Referenced node id.
        node: NodeId,
    },
    /// A `StartNode` or `StopNode` action references no world participant.
    UndeclaredNodeScheduleTarget {
        /// Event containing the invalid action.
        event: EventId,
        /// Referenced node id.
        node: NodeId,
    },
    /// A `StartNode` or `StopNode` action references no baked node.
    UnbakedNodeScheduleTarget {
        /// Event containing the invalid action.
        event: EventId,
        /// Referenced node id.
        node: NodeId,
    },
    /// Non-repeatable events contain a dependency cycle.
    NonRepeatableCycle {
        /// Participating event ids in deterministic DFS order.
        events: Vec<EventId>,
    },
    /// An event cannot be reached from any graph entrypoint.
    UnreachableEvent {
        /// Unreachable event id.
        event: EventId,
    },
    /// A console-match predicate contains an invalid regex program.
    InvalidRegex {
        /// Event containing the invalid regex.
        event: EventId,
        /// Regex pattern that failed validation.
        pattern: String,
        /// Stable validation failure text from the regex compiler.
        reason: String,
    },
}

impl fmt::Display for EventGraphError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateEventId { event } => {
                write!(
                    formatter,
                    "event graph contains duplicate event `{}`",
                    event.name
                )
            }
            Self::RepeatableEntrypoint { event } => {
                write!(
                    formatter,
                    "event graph entrypoint `{}` cannot be repeatable",
                    event.name
                )
            }
            Self::UnknownEventReference { event, reference } => {
                write!(
                    formatter,
                    "event `{}` references unknown event `{}`",
                    event.name, reference.name
                )
            }
            Self::UnknownTimerReference { event, timer } => {
                write!(
                    formatter,
                    "event `{}` references unknown timer `{}`",
                    event.name, timer.name
                )
            }
            Self::UnknownAssertionReference { event, assertion } => {
                write!(
                    formatter,
                    "event `{}` references unknown assertion `{}`",
                    event.name, assertion.name
                )
            }
            Self::EmptyCompound { event, kind } => {
                write!(
                    formatter,
                    "event `{}` contains empty compound predicate `{kind}`",
                    event.name
                )
            }
            Self::GuestMarkerWithoutWhiteBoxOptIn { event, marker } => {
                write!(
                    formatter,
                    "event `{}` uses guest marker `{}` without a white-box-enabled node",
                    event.name, marker.name
                )
            }
            Self::NodeReferenceRequiresWorld { event, node } => {
                write!(
                    formatter,
                    "event `{}` references node `{}` without a world",
                    event.name, node.name
                )
            }
            Self::LinkReferenceRequiresWorld { event, link } => {
                write!(
                    formatter,
                    "event `{}` references link `{}` without a world",
                    event.name, link.name
                )
            }
            Self::UnknownNodeReference { event, node } => {
                write!(
                    formatter,
                    "event `{}` references unknown node `{}`",
                    event.name, node.name
                )
            }
            Self::UnknownLinkReference { event, link } => {
                write!(
                    formatter,
                    "event `{}` references unknown link `{}`",
                    event.name, link.name
                )
            }
            Self::UnknownDeviceReference { event, device } => {
                write!(
                    formatter,
                    "event `{}` references unknown device `{}`",
                    event.name, device.name
                )
            }
            Self::DeviceKindMismatch {
                event,
                device,
                expected,
                actual,
            } => {
                write!(
                    formatter,
                    "event `{}` uses {} device `{}` as a {} device",
                    event.name,
                    world_device_kind_name(*actual),
                    device.name,
                    world_device_kind_name(*expected)
                )
            }
            Self::NodeScheduleTargetRequiresWorld { event, node } => {
                write!(
                    formatter,
                    "event `{}` schedules node `{}` without a world",
                    event.name, node.name
                )
            }
            Self::UndeclaredNodeScheduleTarget { event, node } => {
                write!(
                    formatter,
                    "event `{}` schedules undeclared node `{}`",
                    event.name, node.name
                )
            }
            Self::UnbakedNodeScheduleTarget { event, node } => {
                write!(
                    formatter,
                    "event `{}` schedules unbaked node `{}`",
                    event.name, node.name
                )
            }
            Self::NonRepeatableCycle { events } => {
                let names = events
                    .iter()
                    .map(|event| event.name.as_str())
                    .collect::<Vec<_>>()
                    .join(" -> ");
                write!(
                    formatter,
                    "event graph contains non-repeatable dependency cycle `{names}`"
                )
            }
            Self::UnreachableEvent { event } => {
                write!(formatter, "event `{}` is unreachable", event.name)
            }
            Self::InvalidRegex { event, reason, .. } => {
                write!(
                    formatter,
                    "event `{}` has invalid regex: {reason}",
                    event.name
                )
            }
        }
    }
}

impl Error for EventGraphError {}
