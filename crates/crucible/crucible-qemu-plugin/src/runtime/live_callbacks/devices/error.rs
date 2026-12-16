//! Error type for live block, 9p, and accelerator plugin callbacks.

use super::*;

/// A live block or 9p callback registration/dispatch error.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LiveDeviceCallbackError {
    /// A fork-child generation did not exactly advance the live device owner.
    #[error(
        "fork-child process generation expected parent {expected_parent}, supplied parent {supplied_parent}, child {supplied_child}"
    )]
    ProcessGeneration {
        /// Generation currently retained by the callback owner.
        expected_parent: u64,
        /// Parent generation supplied by the child plan.
        supplied_parent: u64,
        /// Child generation supplied by the child plan.
        supplied_child: u64,
    },
    /// An accelerator shared-memory operation failed.
    #[error("accelerator shared-memory operation failed: {source}")]
    AcceleratorRing {
        /// Underlying SPSC error.
        source: crucible_qemu_shmem::SpscRingError,
    },
    /// An accelerator record was not canonical.
    #[error("accelerator record is invalid: {source}")]
    AcceleratorEntry {
        /// Underlying fixed-record error.
        source: crucible_qemu_shmem::AcceleratorEntryError,
    },
    /// Accelerator device-I/O freeze accounting failed.
    #[error("accelerator device-I/O freeze failed: {source}")]
    AcceleratorFreeze {
        /// Underlying freeze-state error.
        source: crate::DeviceIoFreezeError,
    },
    /// The accelerator class was outside the closed public enum.
    #[error("unknown accelerator class {class_id}")]
    UnknownAcceleratorClass {
        /// Rejected class number.
        class_id: u16,
    },
    /// A request sequence was reused before its lifecycle ended.
    #[error("duplicate accelerator sequence {sequence}")]
    DuplicateAcceleratorSequence {
        /// Reused publication sequence.
        sequence: u64,
    },
    /// A completion did not correspond to a submitted request.
    #[error("unknown accelerator sequence {sequence}")]
    UnknownAcceleratorSequence {
        /// Completion sequence without a pending request.
        sequence: u64,
    },
    /// A completion's envelope disagreed with the submitted request.
    #[error("invalid accelerator completion for sequence {sequence}")]
    InvalidAcceleratorCompletion {
        /// Completion sequence whose envelope was invalid.
        sequence: u64,
    },
    /// QEMU began a second accelerator restore transaction.
    #[error("accelerator restore transaction is already active")]
    AcceleratorRestoreAlreadyActive,
    /// QEMU staged or committed without beginning an accelerator restore.
    #[error("accelerator restore transaction is not active")]
    AcceleratorRestoreNotActive,
    /// A staged restore entry was malformed, duplicated, or conflicted.
    #[error("invalid accelerator restore entry for sequence {sequence}")]
    InvalidAcceleratorRestore {
        /// Rejected sequence.
        sequence: u64,
    },
    /// The restore batch ended with a different number of entries than declared.
    #[error("accelerator restore declared {expected} entries but staged {observed}")]
    AcceleratorRestoreCountMismatch {
        /// Count declared by QEMU before staging.
        expected: u32,
        /// Number of valid entries staged.
        observed: usize,
    },
    /// Live callback activity conflicted with a staged restore before commit.
    #[error("accelerator restore entries conflict with live transport state")]
    AcceleratorRestoreConflict,
    /// A completion exceeded QEMU's guest-provided output buffer.
    #[error("accelerator completion {sequence} length {len} exceeds capacity {capacity}")]
    AcceleratorOutputTooLarge {
        /// Completion publication sequence.
        sequence: u64,
        /// Returned output length.
        len: usize,
        /// Available guest buffer capacity.
        capacity: usize,
    },
    /// Registration-fixed block state or callback handling failed.
    #[error("live block callback failed: {source}")]
    Block {
        /// Underlying safe block callback error.
        source: BlockIoError,
    },
    /// A raw block request could not be converted to the safe wire model.
    #[error("live block request conversion failed: {source}")]
    BlockWire {
        /// Underlying block wire error.
        source: BlockWireError,
    },
    /// A transport reset appeared where the driver expected a primary result.
    #[error("block request {request_id} returned reset as its primary completion")]
    UnexpectedBlockResetPrimary {
        /// Request whose primary completion was invalid.
        request_id: u32,
    },
    /// A duplicate-only status appeared in a primary request poll.
    #[error("block request {request_id} returned a duplicate-only primary completion")]
    UnexpectedBlockDuplicatePrimary {
        /// Request whose primary completion was invalid.
        request_id: u32,
    },
    /// A second primary response arrived for an already-buffered block request.
    #[error("duplicate block response for in-flight request ({epoch}, {request_id})")]
    DuplicateBlockResponse {
        /// Request epoch of the duplicated response.
        epoch: u64,
        /// Request id of the duplicated response.
        request_id: u32,
    },
    /// QEMU attempted to commit without first preparing a block event.
    #[error("no block transport event is prepared for commit")]
    NoPreparedBlockEvent,
    /// VMState attempted to save or restore while transport state was in flight.
    #[error(
        "block transport continuation is busy: {block_tokens} requests, {retry_authorizations} retry authorizations, prepared_event={prepared_event}"
    )]
    TransportContinuationBusy {
        /// Submitted requests not yet terminally polled.
        block_tokens: usize,
        /// Preserve-ID retry authorizations not yet resubmitted.
        retry_authorizations: usize,
        /// Whether an event was prepared but not committed.
        prepared_event: bool,
    },
    /// Logical restore attempted to reset 9p continuation while requests were in flight.
    #[error("9p continuation is busy: {ninep_tokens} requests in flight")]
    NinePContinuationBusy {
        /// Submitted 9p requests not yet terminally polled.
        ninep_tokens: usize,
    },
    /// Registration-fixed 9p state or callback handling failed.
    #[error("live 9p callback failed: {source}")]
    NineP {
        /// Underlying safe 9p callback error.
        source: NinePIoError,
    },
    /// The live device state was not installed before callback dispatch.
    #[error("live block/9p callback state is unavailable")]
    StateUnavailable,
    /// A device callback re-entered while mutable callback state was borrowed.
    #[error("live block/9p callback state was re-entered")]
    CallbackReentered,
    /// A previous callback panic poisoned the device state.
    #[error("live block/9p callback state is poisoned")]
    StatePoisoned,
    /// QEMU and the plugin's fixed request sequence disagreed.
    #[error(
        "live {family} request identity mismatch: QEMU supplied ({qemu_epoch}, {qemu_request_id}), plugin expected ({plugin_epoch}, {plugin_request_id})"
    )]
    RequestIdMismatch {
        /// Device callback family.
        family: &'static str,
        /// Driver-supplied request epoch.
        qemu_epoch: u64,
        /// Driver-supplied request id.
        qemu_request_id: u32,
        /// Plugin's current request epoch.
        plugin_epoch: u64,
        /// Plugin's next fixed request id.
        plugin_request_id: u32,
    },
    /// QEMU polled a request that was not retained after submit.
    #[error("live {family} poll named unknown request ({epoch}, {request_id})")]
    UnknownRequest {
        /// Device callback family.
        family: &'static str,
        /// Unknown request epoch.
        epoch: u64,
        /// Unknown request id.
        request_id: u32,
    },
    /// QEMU supplied a null pointer for a nonempty payload.
    #[error("live {family} payload is null for nonzero length {len}")]
    NullPayload {
        /// Device callback family.
        family: &'static str,
        /// Claimed payload length.
        len: usize,
    },
    /// QEMU supplied a null writable buffer with nonzero capacity.
    #[error("live {family} output is null for nonzero capacity {capacity}")]
    NullOutput {
        /// Device callback family.
        family: &'static str,
        /// Claimed writable capacity.
        capacity: usize,
    },
    /// A payload pointer was present for an operation that forbids one.
    #[error("live {family} unexpectedly supplied a payload pointer for length {len}")]
    UnexpectedPayloadPointer {
        /// Device operation.
        family: &'static str,
        /// Supplied request length.
        len: usize,
    },
    /// A request length cannot fit the deterministic wire format.
    #[error("live {family} request length {len} cannot fit the wire format")]
    RequestLengthOverflow {
        /// Device operation.
        family: &'static str,
        /// Unrepresentable length.
        len: usize,
    },
    /// Pointer-derived and ABI-declared request lengths disagreed.
    #[error("live {family} request length mismatch: declared {declared}, observed {observed}")]
    RequestLengthMismatch {
        /// Device operation.
        family: &'static str,
        /// ABI length.
        declared: usize,
        /// Borrowed slice length.
        observed: usize,
    },
    /// QEMU supplied an unknown block operation constant.
    #[error("live block callback supplied unknown operation {operation}")]
    UnknownBlockOperation {
        /// Unknown operation value.
        operation: u32,
    },
    /// QEMU supplied operation-inconsistent flush fields.
    #[error(
        "live block flush is malformed: offset={offset}, len={len}, payload_pointer={has_payload}"
    )]
    MalformedFlush {
        /// Unexpected offset.
        offset: u64,
        /// Unexpected payload length.
        len: usize,
        /// Whether a non-null payload was supplied.
        has_payload: bool,
    },
    /// A response length cannot fit QEMU's signed poll return type.
    #[error("live {family} response length {len} cannot fit i64")]
    ResponseLengthOverflow {
        /// Device callback family.
        family: &'static str,
        /// Unrepresentable response length.
        len: usize,
    },
    /// QEMU supplied a buffer too small for a fixed response envelope.
    #[error("live {family} buffer has {observed} bytes but requires at least {required}")]
    ResponseBufferTooSmall {
        /// Device callback family.
        family: &'static str,
        /// Minimum fixed capacity.
        required: usize,
        /// Supplied capacity.
        observed: usize,
    },
    /// QEMU changed a retained 9p response capacity before polling.
    #[error(
        "live {family} request {request_id} response capacity changed from {registered} to {observed}"
    )]
    ResponseCapacityChanged {
        /// Device callback family.
        family: &'static str,
        /// Request id whose capacity changed.
        request_id: u32,
        /// Submit-time response capacity.
        registered: usize,
        /// Poll-time output capacity.
        observed: usize,
    },
}
