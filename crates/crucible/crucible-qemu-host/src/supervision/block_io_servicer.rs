//! Host block-I/O servicer for a live QEMU node's `SLOT_BLK_IO` rings.
//!
//! A live guest with a `crucible-shmem` virtio-blk device issues real block
//! reads and writes (the kernel's partition probe alone issues reads). The
//! `crucible-shmem` QEMU driver places each request as a [`FrameEntry`] on the
//! VM-to-device `SLOT_BLK_IO` ring, and the guest blocks until the matching
//! response frame appears on the device-to-VM ring. Nothing services that ring
//! by default, so the guest stalls on its first block request -- the gap this
//! runtime closes.
//!
//! [`QemuLiveBlockIoServicer`] maps the shared-memory region read-write (an
//! independent `MAP_SHARED` view of the same descriptor the node's channel maps)
//! and composes a deterministic [`BlockDevice`] over a fixed [`BaseImage`]. Each
//! [`QemuLiveBlockIoServicer::service`] call drains newly arrived request frames,
//! COMPUTEs each into an ordered in-flight response at its exact
//! `delivery_icount` (`ceil(vt(request_icount) + BlockLatency)`), then DELIVERs
//! every response whose `delivery_icount` is at or below the supplied guest
//! icount onto the response ring.
//!
//! ```text
//! service(guest_icount):
//!   ring pair = region.node_directed_ring_pair_mut(vm, vm->BLK, BLK->vm)
//!   process_shmem_inbox(request ring)  -> COMPUTE responses into in-flight queue
//!   advance_to_shmem(guest_icount, response ring) -> DELIVER due responses
//!   report { processed, delivered, next_completion_icount }
//! ```
//!
//! The host never invents a completion time: `delivery_icount` is a pure function
//! of the request icount, the modeled latency, and the fixed icount shift, so the
//! serviced I/O stays icount-deterministic. [`QemuLiveBlockIoServiceStep`]
//! exposes the device's next completion icount, which is the exact device horizon
//! a time-owning plugin must advance to before a blocked guest can complete.
//!
//! # Determinism invariant
//!
//! Servicing is a pure function of the observed guest icount. The host poll
//! cadence may change *when* [`QemuLiveBlockIoServicer::service`] runs and *how
//! many* frames it batches per call, but never *which* requests are processed,
//! their COMPUTE result, their order, or their `delivery_icount`: requests are
//! drained in SPSC FIFO order and delivered by the `(delivery_icount, src, seq)`
//! total order, gated on the passed-in guest icount rather than any host clock.
//! Two runs of the same guest therefore observe the identical processed sequence
//! and identical delivery icounts regardless of poll jitter.
//!
//! # Mapping discipline
//!
//! Unlike the observer-only [`crate::QemuLiveHostIoRuntime`], this servicer is a
//! participant: it holds an independent writable mapping. That writable authority
//! is deliberately confined to the `SLOT_BLK_IO` ring pair reached through
//! [`node_directed_ring_pair_mut`](MappedSetupRegion::node_directed_ring_pair_mut)
//! -- the request-ring read cursor, the response-ring frames, and the guest slot's
//! atomic wake word (the SPSC producer/consumer wakes). It never writes the guest
//! node slot's observed fields (current icount, fingerprint, idle state); those
//! stay the read-only province of the runtime, so the block servicer cannot
//! perturb the state the determinism gates observe.

use std::fs::File;
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crucible_device::block::BlockFaultWriteDisposition;
use crucible_device::block::{
    BlockArrayDirtyRange, BlockCompletionDurability, BlockDeliveryOpportunity,
    BlockDurabilityConfig, BlockErrorCode, BlockExecutionOpportunity,
    BlockExternalDurabilityDependency, BlockFaultState, BlockOp, BlockPersistenceMediaOutcome,
    BlockPersistenceOpportunity, BlockRequestPersistenceOpportunity, BlockResponse,
    BlockRetainedRelease, BlockRetainedReleaseOutcome, BlockServiceCompletion, BlockStatus,
    BlockStorageOutcome, ResolvedBlockControllerTransition, ResolvedBlockDeliveryDirective,
    ResolvedBlockExecutionDirective, ResolvedBlockFaultDirective, ResolvedBlockMediaRule,
    ResolvedBlockPersistenceMediaDirective, ResolvedBlockRequestPersistenceDirective,
    install_cross_device_misdirected_persistence,
};
use crucible_device::{
    BaseImage, BlockDevice, BlockLatency, BlockRequest, BlockRequestIdentity, DeviceError, IoCore,
    Request,
};
use crucible_engine::ContentHash;
use crucible_engine::formal_trace::{
    DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES, FormalEventSink, FormalSinkSlot, FormalTraceEvent,
    TraceChannel, encode_bounded_hex_prefix,
};
use crucible_qemu_shmem::{
    MappedDirectedRingMut, MappedNodeRingPairMut, MappedSetupRegion, MappedSetupRegionAccessError,
    RegionHeaderSnapshot, SLOT_BLK_IO, STATUS_IDLE, STATUS_RUNNING, SetupRegionMapError,
    mmap_setup_region,
};
use thiserror::Error;

use crate::QemuLiveBlockIoServicerCheckpoint;

/// In-flight request-queue capacity for the servicer's I/O core.
const SERVICER_INBOX_CAPACITY: u64 = 16;
/// In-flight response-queue capacity for the servicer's I/O core.
const SERVICER_OUTBOX_CAPACITY: u64 = 16;
/// Hard settle bound for pre-scheduler block initialization.
const INITIALIZATION_SETTLE_STEPS: usize = 4_096;

mod diagnostics;
mod servicer;
mod shared_device;

pub use diagnostics::{
    BlockIoDiagnostics, BlockIoDiagnosticsSnapshot, QemuLiveBlockIoServicerError,
};
#[cfg(test)]
use servicer::*;
pub use servicer::{
    QemuLiveBlockIoDeliveryStep, QemuLiveBlockIoHostWorkPin, QemuLiveBlockIoIntakeStep,
    QemuLiveBlockIoObservedRequest, QemuLiveBlockIoServiceStep, QemuLiveBlockIoServicer,
    block_op_is_fua, block_op_payload_prefix_hex, block_response_status_fields,
};
pub use shared_device::QemuSharedBlockDevice;

#[cfg(test)]
mod tests;
