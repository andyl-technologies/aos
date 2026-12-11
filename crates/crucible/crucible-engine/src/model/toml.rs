//! TOML schema types and semantic conversion helpers.
//!
//! Current scenario triggers and relative timers retain exact picosecond ticks;
//! separately declared nanosecond fields retain checked unit conversion.

use super::*;
use crucible_campaign::SelectableDeclaration;

fn authored_duration_from_nanos(nanos: u64) -> Result<SimDuration, EngineError> {
    SimDuration::from_nanoseconds(nanos)
        .map_err(|error| scenario_serialization_error(error.to_string()))
}

fn authored_duration_to_nanos(duration: SimDuration) -> Result<u64, EngineError> {
    duration
        .nanoseconds_exact()
        .map_err(|error| scenario_serialization_error(error.to_string()))
}

pub(super) fn validate_link_transport(link: &LinkDef) -> Result<(), EngineError> {
    let latency = link.latency();
    let jitter = link.jitter();
    if latency < MIN_LINK_LATENCY {
        return Err(EngineError::WorldLinkLatencyBelowFloor {
            link: link.clone(),
            latency,
            minimum: MIN_LINK_LATENCY,
        });
    }
    if latency
        .ticks
        .checked_sub(jitter.ticks)
        .is_none_or(|effective| effective < MIN_LINK_LATENCY.ticks)
    {
        return Err(EngineError::WorldLinkJitterBelowLatencyFloor {
            link: link.clone(),
            latency,
            jitter,
            minimum: MIN_LINK_LATENCY,
        });
    }

    Ok(())
}

pub(super) const SCENARIO_FORM_BINARY_MAGIC_V9: &[u8] = b"crucible.scenario-def-form.v9\0";
pub(super) const REPRODUCTION_ARTIFACT_BINARY_MAGIC_V9: &[u8] =
    b"crucible.reproduction-artifact.v9\0";
pub(super) const SCHEDULE_BINARY_MAGIC_V5: &[u8] = b"crucible.schedule.v5\0";
pub(super) const WORLD_BINARY_MAGIC_V6: &[u8] = b"crucible.world.v6\0";
pub(super) const PLAN_BINARY_MAGIC: &[u8] = b"crucible.plan.v6\0";
pub(super) const PROPERTIES_BINARY_MAGIC: &[u8] = b"crucible.properties.v2\0";
pub(super) const PREDICATE_BINARY_MAGIC: &[u8] = b"crucible.predicate.v2\0";
pub(super) const ACTION_BINARY_MAGIC: &[u8] = b"crucible.action.v2\0";
pub(super) const CONTROL_OPERATION_KIND_BINARY_MAGIC: &[u8] =
    b"crucible.control-operation-kind.v1\0";
pub(super) const SEED_BINARY_MAGIC: &[u8] = b"crucible.seed.v1\0";
pub(super) const CHECKPOINT_BINARY_MAGIC_V7: &[u8] = b"crucible.checkpoint.v7\0";
pub(super) const SCHEDULER_STATE_BINARY_MAGIC: &[u8] = b"crucible.scheduler-state.v3\0";
pub(super) const PREEMPTION_DECISION_BINARY_MAGIC: &[u8] = b"crucible.preemption-decision.v3\0";
pub(super) const MAX_SCENARIO_BINARY_COLLECTION_ITEMS: usize = 1_000_000;
pub(super) const MAX_SCENARIO_BINARY_STRING_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_SCENARIO_BINARY_BLOB_BYTES: usize = 256 * 1024 * 1024;
pub(super) const MAX_REPRODUCTION_SCENARIO_BLOB_BYTES: usize =
    MAX_SCENARIO_BINARY_BLOB_BYTES + HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES;
pub(super) const MAX_SCENARIO_TOML_BYTES: usize = 256 * 1024 * 1024;
const SCENARIO_TOML_SCHEMA_V9: &str = "crucible.scenario.v9";

pub(super) fn validate_scenario_toml_size(input: &str) -> Result<(), EngineError> {
    if input.len() > MAX_SCENARIO_TOML_BYTES {
        return Err(scenario_serialization_error(format!(
            "scenario TOML contains {} bytes, hard limit is {MAX_SCENARIO_TOML_BYTES}",
            input.len()
        )));
    }
    Ok(())
}

#[path = "toml/plan.rs"]
mod plan;
#[path = "toml/properties.rs"]
mod properties;
#[path = "toml/schema.rs"]
mod schema;
#[path = "toml/world.rs"]
mod world;

pub(super) use plan::*;
pub(super) use properties::*;
pub(super) use schema::*;
pub(super) use world::*;
