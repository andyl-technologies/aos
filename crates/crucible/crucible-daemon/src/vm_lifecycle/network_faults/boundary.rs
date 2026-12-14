//! Timed state owned by boundary-phase network effects.
//!
//! Boundary effects mutate adapter state rather than individual frames.  This
//! module records those mutations, derives exact scheduler wakeups, and applies
//! their live consequences when later frame opportunities cross the target.

use super::*;

mod apply;
mod control_plane;
mod forwarding;
mod state_types;

#[cfg(test)]
use state_types::{AssociationPhase, AssociationState, ContactPlanState};
pub(super) use state_types::{
    BoundaryNetworkApplication, BoundaryNetworkState, ControlPlaneOutcome, ControlPlaneOutcomeKind,
    QueuedNetworkControlEvent,
};

#[cfg(test)]
#[path = "boundary/tests.rs"]
mod tests;
