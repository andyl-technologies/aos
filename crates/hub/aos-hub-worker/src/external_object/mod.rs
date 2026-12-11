//! Bounded external metadata execution with persistent per-key uncertainty.
//!
//! It accepts metadata PUT, historical guarded HEAD and qualified private-stage
//! controls. None of these receipts enables provider domains or business flows.
//! Bodies and credentials stay at the byte executor. A compact addressed DO
//! retains admission floors, pending turns and permanent terminal receipts.
//! Configuration is independently reviewed input, not provider qualification.
//! No domain is enabled by this module or by its local fault fixture.

#[cfg(target_arch = "wasm32")]
mod request_capacity;

#[cfg(any(test, target_arch = "wasm32"))]
mod read_ownership;

#[cfg(target_arch = "wasm32")]
pub(crate) use request_capacity::raw::with_response as configured_provider_response;

mod config;
mod inspection;
pub(crate) use inspection::batch::{
    collect as collect_guarded_git_reads, decode_projection as decode_guarded_git_projection,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use inspection::installed_inventory_mode;
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) use inspection::InventoryDomainMode;
mod copy;
mod mirror;

#[cfg(target_arch = "wasm32")]
pub(crate) use mirror::dispatch as dispatch_external_mirror;

#[cfg(target_arch = "wasm32")]
pub(crate) use mirror::guard_address as mirror_guard_address;

#[cfg(target_arch = "wasm32")]
pub(crate) use copy::{
    execute_scan_read, fetch_control as fetch_copy, fetch_metadata as fetch_copy_metadata,
};
mod delete_config;
mod deletion;
mod observation;
pub(crate) mod oci;

#[cfg(target_arch = "wasm32")]
pub(crate) use oci::stage as stage_oci;

#[cfg(target_arch = "wasm32")]
pub(crate) use oci::fetch as fetch_oci;
mod protocol;
mod stage;
mod state;

#[cfg(all(target_arch = "wasm32", feature = "do-e2e"))]
pub(crate) use stage::lease_scale::fetch as fetch_lease_scale;

#[cfg(all(target_arch = "wasm32", feature = "do-e2e"))]
pub(crate) use copy::conformance_fetch as copy_conformance_fetch;

#[cfg(target_arch = "wasm32")]
mod prepared_control;
#[cfg(target_arch = "wasm32")]
pub(crate) use prepared_control::put as put_prepared_control;

#[cfg(target_arch = "wasm32")]
mod executor;
#[cfg(target_arch = "wasm32")]
mod frozen;
#[cfg(target_arch = "wasm32")]
mod storage;
#[cfg(target_arch = "wasm32")]
pub(crate) use frozen::check_cleanup_ready;

#[cfg(target_arch = "wasm32")]
pub(crate) use executor::{deny_legacy, fetch, PATH};
#[cfg(target_arch = "wasm32")]
pub(crate) use executor::{execute_delete_plan, execute_probe_plan, lookup_delete_plan};
#[cfg(target_arch = "wasm32")]
pub(crate) use observation::fetch as fetch_observation;
#[cfg(target_arch = "wasm32")]
pub(crate) use observation::fetch_semantic as fetch_semantic_observation;
#[cfg(target_arch = "wasm32")]
pub use storage::ExternalObjectGuard;

/// Selects only the independently installed external physical guard role.
#[cfg(target_arch = "wasm32")]
pub(crate) fn projection_guard_key(
    env: &worker::Env,
) -> anyhow::Result<aos_hub_db::storage_work::StorageWorkKey> {
    storage::key(env)
}

#[cfg(target_arch = "wasm32")]
pub(crate) use stage::resolve_external_profiles;
#[cfg(target_arch = "wasm32")]
pub(crate) use stage::{
    acknowledged_destination_parts, check_direct_available, direct_abort, direct_baseline,
    direct_final, direct_source, prepare_direct_destination,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use stage::{admit_stage_read, read_stage_metadata};
#[cfg(target_arch = "wasm32")]
pub(crate) use stage::{InlineWrite, PreparedInlineWrite};
#[cfg(target_arch = "wasm32")]
pub(crate) use stage::{
    execute_stage, execute_stage_reserving_before_begin, execute_stage_with_signal,
    fetch as fetch_stage, BeginCapacity,
};
#[cfg(all(target_arch = "wasm32", not(feature = "do-e2e")))]
pub(crate) use stage::execute_stage_observed;
#[cfg(target_arch = "wasm32")]
pub(crate) use stage::{
    prepare_stage_identity_with_cutoff, prepare_stage_read_recovery, prepare_stage_request,
    prepare_stage_request_with_cutoff, presign_registered_parts,
};

#[cfg(test)]
mod frozen_tests;
#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
pub(crate) use oci::source_fetch as fetch_oci_source;

#[cfg(target_arch = "wasm32")]
pub(crate) use oci::cleanup_fetch as fetch_oci_cleanup;

#[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
pub(crate) use stage::execute_stage_observed_with_fault;

#[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
pub(crate) use stage::observation::Attempt as VerificationFaultAttempt;

/// Executes existing typed parsers under current closed source ownership.
#[cfg(target_arch = "wasm32")]
pub(crate) use inspection::execute as execute_inspection;
#[cfg(target_arch = "wasm32")]
pub(crate) use inspection::execute_prepared as inspect_prepared_control;

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) use stage::state::MAX_PENDING_DESTINATION_PARTS;
