//! Production signal coordination for live World-backed block and 9p devices.
//!
//! Coordinators fail closed after admission and evaluate only authenticated opportunities.
//! Shared-memory request coordinates are logical ticks; this boundary does not
//! observe the separate raw retired-instruction counter.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;

mod bindings;
mod choice_pause;
mod observation_journal;
mod resource_limits;

pub(super) use bindings::{
    ProductionBlockBinding, ProductionNinepBinding, block_binding_for_vm, ninep_binding_for_vm,
};
pub(in crate::vm_lifecycle) use choice_pause::{
    PendingStoragePreselectionCutpoint, SharedLiveStorageChoicePause,
};
use resource_limits::{reserve_storage_resource, storage_resource_error};

use crucible_device::block::{
    BaseImage, BlockDurabilityConfig, BlockFaultMisdirectionDestination, BlockFaultReadTransform,
    BlockFaultWriteDisposition, BlockOp, BlockPersistenceMediaOutcome, BlockRequest,
    BlockRetainedRelease, BlockServiceCompletion, BlockStorageOutcome,
    ResolvedBlockDeliveryDirective, ResolvedBlockExecutionDirective, ResolvedBlockMediaRule,
    ResolvedBlockRequestPersistenceDirective,
};
use crucible_device::{
    FsTree, NinepLatency, NinepObjectVersion, NinepOperation, NinepRequestOpportunity,
    NinepResultDirective, NinepVisibilityLookup, NinepVisibilityPolicy, NinepVisibilityRelease,
    NinepVisibilityScope, NinepVisibilityState, NinepVisibilityUpdate,
    ResolvedNinepRequestDirective,
};
use crucible_engine::model::{
    ContentHash, EffectSpecification, FAULT_RUNTIME_STATE_VERSION, FaultCoordinate, FaultObjectId,
    FaultObservation, FaultObservationKind, FaultOperation, FaultOpportunity, FaultPhase,
    FaultResourceLimitError, FaultResourceLimits, FaultSignalPlan, NinePResultKind,
    OpportunityPayload, ResolvedBindingAction, ResolvedFaultTarget, StorageEffectSpecification,
    StoragePolicyArtifactKind, StoragePolicyNinePVisibilityScope, World, WorldIoNodeKind,
};
use crucible_qemu_host::{
    ProductionFaultRuntime, QemuAsyncDriverRuntimeError, QemuBlockFaultCoordinator,
    QemuLive9pIoServiceStep, QemuLive9pIoServicer,
    QemuLive9pResponseEvidence as LiveNinepResponseEvidence, QemuLiveBlockIoDeliveryStep,
    QemuLiveBlockIoIntakeStep, QemuLiveBlockIoServiceStep, QemuLiveBlockIoServicer,
    QemuNinepFaultCoordinator, QemuSharedBlockDevice, ResolvedVolatileCacheLoss, StorageArrayError,
    StorageFaultResolutionContext, StorageFaultResolutionError, VolatileCacheLossReplay,
    block_delivery_fault_opportunity, block_durability_config, block_persistence_fault_opportunity,
    block_request_fault_opportunity, block_request_persistence_fault_opportunity,
    merge_block_fault_phase_directive, plan_storage_array_write, read_storage_array,
    resolve_block_controller_transition, resolve_block_fault_directive,
    resolve_block_persistence_media_directive, resolve_storage_array_baseline,
    resolve_storage_array_policy, resolve_storage_array_rebuild_failure,
    resolve_storage_array_rebuild_service, resolve_volatile_cache_loss,
    storage_array_rebuild_fault_opportunity, storage_recovery_event_key,
};

/// Maximum phase/device settle transitions performed during one host poll.
const HARD_STORAGE_SETTLE_STEPS: usize = 4_096;
/// Maximum undrained signal observations across one backend quantum.
const HARD_STORAGE_FAULT_OBSERVATIONS: usize = 262_144;
type StorageArrayDestinations = Vec<(ContentHash, QemuSharedBlockDevice, Vec<BlockRequest>)>;
type StorageArrayDirtyRanges = Vec<crucible_device::block::BlockArrayDirtyRange>;
type StorageArrayWriteDestinations = (StorageArrayDestinations, StorageArrayDirtyRanges);
type DeviceRuntimeError = QemuAsyncDriverRuntimeError;

/// One deterministic host-serviced I/O completion awaiting event-log publication.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm_lifecycle) struct PendingIoCompletion {
    /// Exact deterministic device completion tick (never wall-clock poll time).
    pub(in crate::vm_lifecycle) completion_ticks: u64,
    /// Owner VM node whose block or 9p device completed the operation.
    pub(in crate::vm_lifecycle) node: NodeId,
    /// Public I/O event kind (`IoEventKind::Any` for block, `IoEventKind::NineP` for 9p).
    pub(in crate::vm_lifecycle) kind: crucible_engine::IoEventKind,
}

/// Globally sequenced fault-observation journal shared by every live adapter.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProductionFaultObservationJournal {
    batches: std::collections::BTreeMap<u64, Vec<FaultObservation>>,
    observations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    io_completions: Vec<PendingIoCompletion>,
}

/// Shared owner of the globally sequenced observation journal.
pub(super) type ProductionStorageObservations = Arc<Mutex<ProductionFaultObservationJournal>>;

/// Authoritative live devices indexed by their immutable World target hashes.
pub(super) type ProductionBlockDevices = Arc<Mutex<BTreeMap<ContentHash, QemuSharedBlockDevice>>>;

struct EvaluatedStoragePhase {
    actions: Vec<ResolvedBindingAction>,
    same_coordinate_sequence: u64,
    journal_sequence: u64,
}

mod block_coordinator;
mod ninep_coordinator;

pub(super) use block_coordinator::ProductionBlockFaultCoordinator;
pub(super) use ninep_coordinator::ProductionNinepFaultCoordinator;

mod ambiguous_commit;
mod coordination;
use ambiguous_commit::*;
use coordination::*;
#[cfg(test)]
#[path = "storage_faults/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "storage_faults/twin_run_tests.rs"]
mod twin_run_tests;
