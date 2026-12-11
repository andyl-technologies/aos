//! Production ownership of signal-driven network interception.
//!
//! The interceptor lives inside the backend quantum loop so committed QEMU
//! frames cannot bypass the exact pre-routing fault boundary. The executable
//! network adapter is layered onto this owner; the runtime itself is never
//! shared through a test-only or process-global side channel.

mod boundary;
mod campaign_state;
mod campaign_trace;
mod evidence;
mod lifecycle;
#[path = "network_faults/ordered_map_entries.rs"]
pub(super) mod ordered_map_entries;
#[path = "network_faults/ordered_nested_map_entries.rs"]
mod ordered_nested_map_entries;
#[cfg(test)]
mod production_evidence;
mod resource_limits;
mod route;
pub(super) use campaign_state::CampaignMarkerRelease;
use campaign_state::CampaignMarkerReleaseRecord;
#[cfg(test)]
use campaign_state::validate_campaign_replay_restore;
pub(super) use campaign_trace::{
    campaign_network_binding_name, split_campaign_network_trace,
    trace_with_campaign_network_records,
};
use evidence::*;

#[cfg(test)]
pub(super) use production_evidence::record_production_effect_rows;

use resource_limits::{
    admit_network_connection_entry, map_network_resource_limit, network_queue_resource_usage,
    reserve_network_resource, reserve_network_resource_u64, stage_pending_network_output,
    validate_pending_network_outputs,
};
use route::{availability_allows, earliest_wakeup, network_effect_application_error};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::*;
use crucible_engine::model::{
    BindingActionKind, ContentHash, EffectSpecification, FAULT_RUNTIME_STATE_VERSION,
    FaultObjectId, FaultObservation, FaultObservationKind, FaultOpportunity, FaultPhase,
    FaultResourceLimitError, FaultResourceLimits, NetworkAvailabilityState,
    NetworkEffectSpecification, NetworkInFlightPolicy, OpportunityPayload, ResolvedBindingAction,
    ResolvedEffectRecord,
};
use crucible_engine::{BackendNetworkOutputInterceptor, SchedulerEventLogAppend};

const HARD_PENDING_NETWORK_FRAMES: usize =
    FaultResourceLimits::compiled_maximum().network_queue_frames as usize;
const HARD_PENDING_NETWORK_BYTES: usize =
    FaultResourceLimits::compiled_maximum().network_queue_bytes as usize;
const HARD_CONTACT_SERVICE_ENTRIES: usize =
    FaultResourceLimits::compiled_maximum().network_contact_entries as usize;
const NETWORK_ADAPTER_CHECKPOINT_VERSION: u16 = 12;
const NETWORK_TICK_RATE_SCALE: u128 =
    1_000_000_000 * crucible_engine::model::SIM_TICKS_PER_NS as u128;

fn network_duration_ticks(nanos: u64) -> Result<u64, SchedulerError> {
    nanos
        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network duration exceeds the exact tick coordinate range"),
        })
}

fn network_signed_duration_ticks(nanos: i64) -> Result<i64, SchedulerError> {
    nanos
        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS as i64)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("network signed duration exceeds the exact tick range"),
        })
}

mod checkpoint;
mod control_transforms;
mod interceptor;
mod state;

use checkpoint::*;
use control_transforms::*;
pub(super) use interceptor::{NetworkFaultRestoreRequest, ProductionFaultNetworkInterceptor};
use state::*;
pub(super) use state::{ProductionFaultEvaluationCursor, SharedProductionFaultEvaluationCursor};

#[cfg(test)]
#[path = "network_faults/tests.rs"]
mod tests;
