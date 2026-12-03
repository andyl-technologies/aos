//! Production resolution of host storage actions into exact block directives.
//!
//! Signal evaluation and keyed hazard decisions occur in `crucible`. This
//! module is the live block-adapter boundary: it consumes only committed,
//! typed [`ResolvedBindingAction`] values for one exact request and translates
//! them into a [`ResolvedBlockFaultDirective`]. It never evaluates signals,
//! consults host time, or silently substitutes a different device behavior.

use crucible_engine::model::{
    BindingActionCause, BindingActionKind, ContentHash, EffectLifetime, EffectSpecification,
    FaultContractError, FaultCoordinate, FaultObjectId, FaultOperation, FaultOpportunity,
    FaultPhase, MappedEffectParameter, OpportunityPayload, ResolvedBindingAction,
    ResolvedFaultTarget, ResolvedMappingOutput, SignalValue, StorageAvailabilityState,
    StorageEffectSpecification, StorageFlushKind, StorageMediaState, StoragePolicyArrayConsistency,
    StoragePolicyArraySelection, StoragePolicyArtifactKind, StoragePolicyCacheEviction,
    StoragePolicyDirtyEviction, StoragePolicyDuplicateCompletion, StoragePolicyPersistenceOrdering,
    StoragePolicyQueueDiscipline, StoragePolicyRebuild, StoragePolicyServiceClass,
    StoragePolicyTransitionPendingOperation, StoragePolicyTransitionRequestIds,
    StoragePolicyTransitionResolvedOperation, StoragePolicyTransitionState,
    StoragePolicyTransitionTopology, StoragePolicyTransitionUnadmitted,
    StoragePolicyTransitionUndeliveredOperation, StoragePolicyTypedResult, StorageReadMutation,
    StorageSelection, StorageVolatileCacheLossKind, StorageVolatileCacheLossSelector,
    StorageWriteDispositionKind, World, WorldCompletionDurability, WorldDiscardSemantics,
    WorldStorageArrayLayout,
};

use crucible_device::block::{
    BlockCompletionDurability, BlockDeliveryOpportunity, BlockDiscardSemantics,
    BlockDuplicatePolicy, BlockDurabilityConfig, BlockFaultAvailability, BlockFaultByteSpan,
    BlockFaultCacheEviction, BlockFaultDirtyEviction, BlockFaultFlushDisposition,
    BlockFaultMisdirectionDestination, BlockFaultReadTransform, BlockFaultResult, BlockFaultState,
    BlockFaultWriteDisposition, BlockMediaRangeState, BlockOp, BlockPersistenceOpportunity,
    BlockPersistenceOrdering, BlockRequest, BlockRequestPersistenceOpportunity, BlockResponse,
    BlockServiceDiscipline, BlockTransitionPending, BlockTransitionResolved, BlockTransitionState,
    BlockTransitionTopology, BlockTransitionUnadmitted, BlockTransitionUndelivered,
    BlockTransportRequestIds, ResolvedBlockCachePolicy, ResolvedBlockControllerTransition,
    ResolvedBlockFaultDirective, ResolvedBlockFlashProgramErase, ResolvedBlockFlashReadDisturb,
    ResolvedBlockFlashRetention, ResolvedBlockFlashRule, ResolvedBlockMediaRule,
    ResolvedBlockPersistenceMediaDirective, ResolvedBlockPersistenceTransform,
    ResolvedBlockServiceClass, ResolvedBlockServiceRule,
};

mod array_policy;
mod block_directive;
mod error;
mod helpers;
mod persistence;

pub use array_policy::{
    resolve_block_controller_transition, resolve_storage_array_baseline,
    resolve_storage_array_policy, resolve_storage_array_rebuild_failure,
    resolve_storage_array_rebuild_service,
};
pub use block_directive::{merge_block_fault_phase_directive, resolve_block_fault_directive};
use helpers::*;
pub use persistence::{resolve_block_persistence_media_directive, resolve_volatile_cache_loss};

pub use error::StorageFaultResolutionError;

/// Scenario-owned entropy used only for keyed storage adapter choices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageFaultResolutionContext {
    scenario_seed: ContentHash,
}

/// Exact, replay-verifiable result of one volatile-cache loss resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedVolatileCacheLoss {
    /// Digest of the complete live entry set observed atomically before loss.
    pub entry_set_digest: [u8; 32],
    /// Canonical sequence set eligible after target and protection filtering.
    pub eligible_sequences: Vec<u64>,
    /// Canonical target-scoped sequence set protected from ordinary power loss.
    pub protected_sequences: Vec<u64>,
    /// Exact canonical sequence set removed by this impulse.
    pub selected_sequences: Vec<u64>,
    /// Actual durable frontier immediately before the loss.
    pub durable_frontier_before: u64,
    /// Actual durable frontier immediately after the selected loss.
    pub durable_frontier_after: u64,
}

/// Effective shared foreground-service limits applied to array rebuild work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedStorageRebuildService {
    /// Minimum active byte rate whose policy opts rebuild into shared service.
    pub bytes_per_second: u64,
    /// Minimum active operation rate, when any contributor constrains IOPS.
    pub operations_per_second: Option<u64>,
    /// Minimum active queue depth whose policy opts rebuild into shared service.
    pub queue_depth: u32,
}

/// One resolved member of a live storage array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedStorageArrayMember {
    /// Stable member identity within the array.
    pub member: FaultObjectId,
    /// Immutable target hash of the authoritative backing block device.
    pub device: ContentHash,
    /// Stable layout ordinal.
    pub ordinal: u16,
    /// Whether the member accepts operations in this state transition.
    pub online: bool,
}

/// Complete closed policy for one live array-state transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedStorageArrayPolicy {
    /// Stable array identity.
    pub array: FaultObjectId,
    /// Immutable target hash of the guest-visible logical block device.
    pub logical_device: ContentHash,
    /// Declared read quorum.
    pub read_quorum: u16,
    /// Declared write quorum.
    pub write_quorum: u16,
    /// Positive stripe chunk size.
    pub chunk_bytes: u64,
    /// Closed logical layout family.
    pub layout: WorldStorageArrayLayout,
    /// Canonically member-ID-ordered backing members.
    pub members: Vec<ResolvedStorageArrayMember>,
    /// Number of online access paths.
    pub online_paths: u16,
    /// Deterministic member-selection policy.
    pub selection: StoragePolicyArraySelection,
    /// Bounded rebuild service policy.
    pub rebuild: StoragePolicyRebuild,
    /// Partial-update consistency policy.
    pub consistency: StoragePolicyArrayConsistency,
    /// Typed failure returned when no legal quorum exists.
    pub failure_result: BlockFaultResult,
}

/// Replay policy for one atomic volatile-cache loss transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolatileCacheLossReplay {
    /// Records the observed entry-set digest for a new execution.
    Record,
    /// Requires the live entry set to match locked replay evidence before mutation.
    Locked {
        /// Digest recorded immediately before the original loss transition.
        expected_entry_set_digest: [u8; 32],
    },
}

impl StorageFaultResolutionContext {
    /// Creates a resolution context from the admitted scenario seed.
    #[must_use]
    pub const fn new(scenario_seed: ContentHash) -> Self {
        Self { scenario_seed }
    }
}

/// Resolves the exact device durability bounds declared by one World target.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError::UnsupportedTarget`] unless `target`
/// resolves to one declared block device.
pub fn block_durability_config(
    world: &World,
    target: &ResolvedFaultTarget,
) -> Result<BlockDurabilityConfig, StorageFaultResolutionError> {
    let persistence = &target_storage_device(world, target)?.persistence;
    Ok(BlockDurabilityConfig {
        length_bytes: persistence.length_bytes,
        atomic_write_bytes: persistence.atomic_write_bytes,
        maximum_request_bytes: persistence.maximum_request_bytes,
        discard_granularity_bytes: persistence.discard_granularity_bytes,
        discard_semantics: match persistence.discard_semantics {
            WorldDiscardSemantics::DeterministicZero => BlockDiscardSemantics::DeterministicZero,
            WorldDiscardSemantics::ReadsOldData => BlockDiscardSemantics::ReadsOldData,
            WorldDiscardSemantics::UndefinedRecorded => BlockDiscardSemantics::UndefinedKeyed,
        },
        volatile_cache_bytes: persistence.volatile_cache_bytes,
        cache_entries: persistence.cache_entries,
        controller_buffer_bytes: persistence.controller_buffer_bytes,
        controller_entries: persistence.controller_entries,
        persistence_dependencies: persistence.persistence_dependencies,
        retained_versions: u32::from(persistence.retained_versions_per_interval),
        completion_durability: match persistence.completion_durability {
            WorldCompletionDurability::ControllerAccepted => {
                BlockCompletionDurability::ControllerAccepted
            }
            WorldCompletionDurability::VolatileCacheAccepted => {
                BlockCompletionDurability::VolatileCacheAccepted
            }
            WorldCompletionDurability::Durable => BlockCompletionDurability::Durable,
        },
    })
}

/// Builds the canonical signal opportunity for one exact block request phase.
///
/// `request_sequence` is the adapter-owned monotone sequence, not the reusable
/// guest request ID. `wire_digest` must be the BLAKE3 digest of the complete
/// immutable request payload observed on the shared-memory ring.
///
/// # Errors
///
/// Returns [`FaultContractError`] when `target` is not a valid storage target or
/// the request range cannot be represented by the opportunity contract.
pub fn block_request_fault_opportunity(
    target: ResolvedFaultTarget,
    request: &BlockRequest,
    wire_digest: [u8; 32],
    phase: FaultPhase,
    coordinate: FaultCoordinate,
    request_sequence: u64,
) -> Result<FaultOpportunity, FaultContractError> {
    let operation = match request.op {
        BlockOp::Read => crucible_engine::model::FaultOperation::StorageRead,
        BlockOp::Write => crucible_engine::model::FaultOperation::StorageWrite,
        BlockOp::Flush => crucible_engine::model::FaultOperation::StorageFlush,
        BlockOp::GetLength => crucible_engine::model::FaultOperation::StorageGetLength,
        BlockOp::Discard => crucible_engine::model::FaultOperation::StorageDiscard,
    };
    let (start_byte, length_bytes) = match request.op {
        BlockOp::Read | BlockOp::Write | BlockOp::Discard => {
            (Some(request.offset), Some(u64::from(request.count)))
        }
        BlockOp::Flush | BlockOp::GetLength => (None, None),
    };
    FaultOpportunity::new(
        target,
        operation,
        phase,
        coordinate,
        request_sequence,
        None,
        OpportunityPayload::StorageRequest {
            request_sequence,
            start_byte,
            length_bytes,
            request_digest: crucible_engine::model::ContentHash { bytes: wire_digest },
        },
    )
}

/// Builds the canonical opportunity for one exact physical-media mutation.
///
/// # Errors
///
/// Returns [`FaultContractError`] when `target` is not a block target or the
/// physical range cannot be represented by the opportunity contract.
pub fn block_persistence_fault_opportunity(
    target: ResolvedFaultTarget,
    persistence: &BlockPersistenceOpportunity,
    coordinate: FaultCoordinate,
) -> Result<FaultOpportunity, FaultContractError> {
    let operation = match persistence.operation {
        BlockOp::Write => FaultOperation::StorageWrite,
        BlockOp::Discard => FaultOperation::StorageDiscard,
        BlockOp::Read | BlockOp::Flush | BlockOp::GetLength => {
            return Err(FaultContractError::InvalidPayload);
        }
    };
    FaultOpportunity::new(
        target,
        operation,
        FaultPhase::Persist,
        coordinate,
        persistence.sequence,
        None,
        OpportunityPayload::StorageRequest {
            request_sequence: persistence.sequence,
            start_byte: Some(persistence.offset),
            length_bytes: Some(u64::from(persistence.count)),
            request_digest: ContentHash {
                bytes: persistence.intended_digest,
            },
        },
    )
}

/// Builds the canonical persist-phase opportunity for a staged request mutation.
///
/// # Errors
///
/// Returns [`FaultContractError`] under the same conditions as
/// [`block_request_fault_opportunity`].
pub fn block_request_persistence_fault_opportunity(
    target: ResolvedFaultTarget,
    persistence: &BlockRequestPersistenceOpportunity,
    coordinate: FaultCoordinate,
) -> Result<FaultOpportunity, FaultContractError> {
    block_request_fault_opportunity(
        target,
        &persistence.request,
        persistence.wire_digest,
        FaultPhase::Persist,
        coordinate,
        persistence.request_sequence,
    )
}

/// Builds one canonical array-rebuild opportunity over a physical member range.
///
/// # Errors
///
/// Returns [`FaultContractError`] when `target` is not a storage target or the
/// physical range is empty or overflows.
pub fn storage_array_rebuild_fault_opportunity(
    target: ResolvedFaultTarget,
    rebuild: &crucible_device::block::BlockArrayRebuildOpportunity,
) -> Result<FaultOpportunity, FaultContractError> {
    FaultOpportunity::new(
        target,
        FaultOperation::StorageRebuild,
        FaultPhase::Persist,
        FaultCoordinate {
            virtual_ticks: rebuild.ready_ticks,
            retired_instructions: None,
        },
        rebuild.sequence,
        None,
        OpportunityPayload::StorageRequest {
            request_sequence: rebuild.sequence,
            start_byte: Some(rebuild.start_byte),
            length_bytes: Some(u64::try_from(rebuild.bytes.len()).unwrap_or(u64::MAX)),
            request_digest: ContentHash::from_bytes(&rebuild.bytes),
        },
    )
}

/// Builds the canonical deliver-phase opportunity for one computed completion.
///
/// # Errors
///
/// Returns [`FaultContractError`] under the same conditions as
/// [`block_request_fault_opportunity`]. The response-bearing delivery envelope
/// is authenticated again when the resolved directive is installed.
pub fn block_delivery_fault_opportunity(
    target: ResolvedFaultTarget,
    delivery: &BlockDeliveryOpportunity,
    coordinate: FaultCoordinate,
) -> Result<FaultOpportunity, FaultContractError> {
    let operation = match delivery.request.op {
        BlockOp::Read => FaultOperation::StorageRead,
        BlockOp::Write => FaultOperation::StorageWrite,
        BlockOp::Flush => FaultOperation::StorageFlush,
        BlockOp::GetLength => FaultOperation::StorageGetLength,
        BlockOp::Discard => FaultOperation::StorageDiscard,
    };
    let (start_byte, length_bytes) = match delivery.request.op {
        BlockOp::Read | BlockOp::Write | BlockOp::Discard => (
            Some(delivery.request.offset),
            Some(u64::from(delivery.request.count)),
        ),
        BlockOp::Flush | BlockOp::GetLength => (None, None),
    };
    let response = delivery
        .response
        .encode()
        .map_err(|_error| FaultContractError::InvalidPayload)?;
    FaultOpportunity::new(
        target,
        operation,
        FaultPhase::Deliver,
        coordinate,
        delivery.request_sequence,
        None,
        OpportunityPayload::StorageCompletion {
            request_sequence: delivery.request_sequence,
            start_byte,
            length_bytes,
            request_digest: ContentHash {
                bytes: delivery.wire_digest,
            },
            response_status: delivery.response.status.to_wire(),
            response_digest: ContentHash::from_bytes(&response),
        },
    )
}

/// Returns the process-independent subscription key stored by the block device.
#[must_use]
pub fn storage_recovery_event_key(event: &FaultObjectId) -> [u8; 32] {
    ContentHash::from_canonical_material("crucible.storage-recovery-event.v1", event.as_str()).bytes
}

fn unsupported(
    action: &ResolvedBindingAction,
    parameter: &'static str,
) -> StorageFaultResolutionError {
    StorageFaultResolutionError::UnsupportedEffect {
        binding: action.binding.clone(),
        parameter,
    }
}

#[cfg(test)]
use block_directive::resolve_block_fault_directive_with_capacity;
#[cfg(test)]
use persistence::select_volatile_cache_loss;
#[cfg(test)]
#[path = "storage_fault_resolver_tests.rs"]
mod tests;
