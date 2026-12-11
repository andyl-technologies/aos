//! Runtime observation and trigger settlement for production VM lifecycles.

use super::*;

#[path = "runtime/checkpoint_readiness.rs"]
mod checkpoint_readiness;
#[path = "runtime/control_boundary.rs"]
mod control_boundary;
#[path = "runtime/debug_coordinates.rs"]
mod debug_coordinates;
#[path = "runtime/debug_evidence.rs"]
mod debug_evidence;
#[path = "runtime/debug_reposition.rs"]
mod debug_reposition;
#[path = "runtime/evidence_snapshot.rs"]
mod evidence_snapshot;
#[path = "runtime/held_host_stop.rs"]
mod held_host_stop;
#[path = "runtime/observation.rs"]
mod observation;
#[path = "runtime/progress.rs"]
pub(super) mod progress;
#[path = "runtime/trigger_settlement.rs"]
mod trigger_settlement;

pub use checkpoint_readiness::ProductionExactCheckpointNotReady;
use control_boundary::*;
use debug_evidence::*;
#[cfg(test)]
pub(super) use debug_reposition::select_nearest_published_debug_checkpoint_candidates;
pub(in crate::vm_lifecycle) use observation::lifecycle_transition_node_state_events;
use observation::*;

fn release_then_record_campaign_marker(
    release: impl FnOnce() -> Result<(), SchedulerError>,
    record: impl FnOnce() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    release()?;
    record()
}

#[cfg(test)]
#[path = "runtime/tests.rs"]
pub(super) mod tests;
