//! Strict semantic validation and canonicalization for the evaluated
//! `aos.provisioning.storage` projection.
//!
//! Nix supplies defaults and merges operator definitions. Rust treats the
//! resulting JSON as an untrusted data contract: unknown fields, malformed
//! paths and identifiers, invalid sizes, and ambiguous growth all fail before
//! the selected storage provider may mutate a disk.
//!
//! Submodules:
//! - `schema`: wire contracts and GPT provenance marker constants.
//! - `canonical`: plan validation, deterministic UUID assignment, and canonicalization.
//! - `observation`: intent, authorized input, instance-facts, and marker validation.
//! - [`install`]: interactive/declarative installation plan validation.
//! - [`topology`]: MD array and encrypted volume topology resolution.

#![forbid(unsafe_code)]

mod canonical;
pub mod install;
mod observation;
mod schema;
pub mod topology;

pub use canonical::{
    assign_missing_partition_uuids, canonicalize_provisioning_plan, normalize_marker_uuid,
    validate_provisioning_plan,
};
pub use observation::{
    observed_instance_facts, validate_authorized_provisioning_input,
    validate_observed_instance_facts, validate_provisioning_intent,
    validate_provisioning_marker_observation,
};
pub use schema::{
    ArraySpec, AuthorizedProvisioningInput, BaseLibraryIdentity, CanonicalPartitionSpec,
    CanonicalPartitionTarget, CanonicalProvisioningPlan, CanonicalProvisioningSource,
    CommittedDivergence, FALLBACK_LABEL, InstanceFactsTrust, OPERATOR_LABEL, ObservedInstanceFacts,
    PENDING_LABEL, PROVENANCE_LABELS, PartitionSpec, ProvisioningAuthorization,
    ProvisioningInitialization, ProvisioningIntent, ProvisioningMarkerObservation,
    ProvisioningMarkerState, ProvisioningPlan, ProvisioningPolicy, ProvisioningTrustMode,
    StoragePlan, SwapSpec,
};
