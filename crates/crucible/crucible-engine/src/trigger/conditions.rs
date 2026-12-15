//! Observable events, condition leaves, checked log prefixes, and state facts.

use super::*;

mod append;
mod evaluator;
mod host_oracle;
mod observable_event;
mod prefix;
mod whitebox_markers;

pub use evaluator::{ConditionEvaluator, ConditionLeaf, ConditionLeafOracle};
pub(super) use evaluator::{ObservedCollection, condition_evaluator_sealed};

pub(crate) use host_oracle::SearchScheduleNamedPredicateHostOracle;
#[cfg(any(debug_assertions, feature = "test-support"))]
pub(crate) use host_oracle::unchecked_host_assertion_oracle_for_test;
pub use host_oracle::*;

pub use observable_event::{ObservableEvent, ObservableEventPayload};

pub use prefix::{
    ConditionEvaluationError, ConditionEventLogPrefix, ObservedOrderingFact, ObservedState,
};
pub(super) use prefix::{
    ObservablePrefixCursor, ObservableTimeTailIndex, deferred_indices_contain,
};

pub(crate) use whitebox_markers::guest_assertion_marker_from_whitebox_body;
pub use whitebox_markers::{
    GuestAssertionDetail, GuestAssertionKind, GuestAssertionMarker, GuestMeasurementEvent,
    GuestMeasurementRational, GuestMeasurementValue, GuestSemanticMarkerDetail,
    observable_event_from_whitebox_marker_payload,
};
