//! Closed CNP/1 protocol envelopes, node descriptors, world-activation frames,
//! stepping/pause/checkpoint/restore frames, and streaming blob control records.
//!
//! ```json
//! {
//!   "payload": {
//!     "client_name": "crucible-coordinator",
//!     "max_blob_bytes": "16777216",
//!     "max_frame_bytes": "1048576",
//!     "protocol_version": 1,
//!     "type": "handshake_request"
//!   },
//!   "request_id": "1",
//!   "version": 1
//! }
//! ```

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_json, deserialize_nonzero_u32, verify_canonical};
use crate::{
    CNP_PROTOCOL_VERSION, CaptureOwnerId, ContentRef, ContractError, ExecutionOwnerId, HashRef, Id,
    NodeId, Position, TimingModel, U64, Validate, Version, invalid, validate_sorted,
};

/// Maximum length in UTF-8 bytes for diagnostic and naming strings in frames.
pub const MAX_TEXT_BYTES: usize = 4096;

/// Identifies the backend provider family serving a simulation node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Deterministic QEMU TCG instruction-count node (`crucible-qemu-host`).
    QemuSim,
    /// gem5 simulator paired with DMTCP checkpoint/restart.
    Gem5Dmtcp,
    /// Opt-in Linux KVM hardware-accelerated quantized compute node.
    KvmQuantized,
    /// Custom or test provider speaking CNP/1.
    Custom,
}

/// Static capability descriptor advertised by a provider for one node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDescriptor {
    /// Logical simulation node identifier.
    pub node_id: NodeId,
    /// Execution owner controlling this node's runtime progress.
    pub execution_owner_id: ExecutionOwnerId,
    /// Capture owner controlling this node's checkpoint state.
    pub capture_owner_id: CaptureOwnerId,
    /// Provider implementation family.
    pub provider: ProviderKind,
    /// Exact or quantized timing capability advertised by this node.
    pub timing: TimingModel,
    /// Whether the node supports checkpoint capture.
    pub supports_checkpoint: bool,
    /// Whether the node supports checkpoint restore.
    pub supports_restore: bool,
}

impl Validate for NodeDescriptor {
    fn validate(&self) -> Result<(), ContractError> {
        self.timing.validate()?;
        if self.supports_restore && !self.supports_checkpoint {
            return Err(invalid(
                "supports_restore",
                "restore support requires checkpoint capture support",
            ));
        }
        Ok(())
    }
}

/// Client opening handshake frame negotiating CNP/1 version and byte ceilings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeRequest {
    /// Requested CNP protocol version (must be [`CNP_PROTOCOL_VERSION`]).
    #[serde(deserialize_with = "deserialize_nonzero_u32")]
    pub protocol_version: Version,
    /// Short ASCII or UTF-8 name identifying the connecting coordinator.
    pub client_name: String,
    /// Maximum single control-frame payload size in bytes proposed by the client.
    pub max_frame_bytes: U64,
    /// Maximum streaming blob transfer size in bytes proposed by the client.
    pub max_blob_bytes: U64,
}

impl Validate for HandshakeRequest {
    fn validate(&self) -> Result<(), ContractError> {
        if self.protocol_version != CNP_PROTOCOL_VERSION {
            return Err(invalid("protocol_version", "unsupported CNP version"));
        }
        validate_nonempty_text(&self.client_name, "client_name")?;
        if self.max_frame_bytes.get() == 0 {
            return Err(invalid("max_frame_bytes", "must be positive"));
        }
        if self.max_blob_bytes.get() == 0 {
            return Err(invalid("max_blob_bytes", "must be positive"));
        }
        Ok(())
    }
}

/// Server handshake reply advertising negotiated limits and hosted nodes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeResponse {
    /// Accepted CNP protocol version.
    #[serde(deserialize_with = "deserialize_nonzero_u32")]
    pub protocol_version: Version,
    /// Short name identifying the provider service.
    pub provider_name: String,
    /// Final negotiated maximum control-frame size in bytes.
    pub negotiated_max_frame_bytes: U64,
    /// Final negotiated maximum streaming blob size in bytes.
    pub negotiated_max_blob_bytes: U64,
    /// Nodes served by this provider, sorted in strictly ascending `node_id` order.
    pub nodes: Vec<NodeDescriptor>,
}

impl Validate for HandshakeResponse {
    fn validate(&self) -> Result<(), ContractError> {
        if self.protocol_version != CNP_PROTOCOL_VERSION {
            return Err(invalid("protocol_version", "unsupported CNP version"));
        }
        validate_nonempty_text(&self.provider_name, "provider_name")?;
        if self.negotiated_max_frame_bytes.get() == 0 {
            return Err(invalid("negotiated_max_frame_bytes", "must be positive"));
        }
        if self.negotiated_max_blob_bytes.get() == 0 {
            return Err(invalid("negotiated_max_blob_bytes", "must be positive"));
        }
        validate_sorted(&self.nodes, |node| node.node_id.as_str(), "nodes")?;
        for node in &self.nodes {
            node.validate()?;
        }
        Ok(())
    }
}

/// Request participating in the whole-world activation barrier for one node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldActivationRequest {
    /// World instance identifier shared across every participating node.
    pub world_id: Id,
    /// Monotonic barrier epoch binding this activation attempt.
    pub barrier_epoch: U64,
    /// Target simulation node to activate.
    pub node_id: NodeId,
    /// Initial superdense coordinate at which the node must become ready.
    pub initial_position: Position,
    /// Optional content-addressed node configuration payload.
    pub config_ref: Option<ContentRef>,
}

impl Validate for WorldActivationRequest {
    fn validate(&self) -> Result<(), ContractError> {
        self.initial_position.validate()?;
        if let Some(config) = &self.config_ref {
            config.validate()?;
        }
        Ok(())
    }
}

/// Response from one node to a whole-world activation barrier request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldActivationResponse {
    /// World instance identifier echoed from the request.
    pub world_id: Id,
    /// Barrier epoch echoed from the request.
    pub barrier_epoch: U64,
    /// Node reporting activation status.
    pub node_id: NodeId,
    /// True only when the node is fully initialized and ready to step.
    pub ready: bool,
    /// Active starting superdense coordinate reached by the node.
    pub active_position: Position,
    /// Effective timing capability bound for the active world.
    pub timing: TimingModel,
    /// Optional human-readable diagnostic (required when `ready` is false).
    pub diagnostic: Option<String>,
}

impl Validate for WorldActivationResponse {
    fn validate(&self) -> Result<(), ContractError> {
        self.active_position.validate()?;
        self.timing.validate()?;
        if let Some(text) = &self.diagnostic {
            validate_nonempty_text(text, "diagnostic")?;
        }
        if !self.ready && self.diagnostic.is_none() {
            return Err(invalid(
                "diagnostic",
                "failed activation response must include a diagnostic message",
            ));
        }
        Ok(())
    }
}

/// Reason a simulation node stopped advancing during a [`StepRequest`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStopReason {
    /// Reached the coordinator's requested target ceiling exactly.
    ReachedCeiling,
    /// Paused cleanly before the ceiling due to a guest or control boundary.
    Paused,
    /// Stopped at an observable device or network I/O boundary.
    IoBoundary,
    /// Quantized window budget elapsed cleanly at a grid boundary.
    WindowBudgetExhausted,
    /// Guest or workload halted cleanly.
    Halted,
}

/// Advances one activated node up to `target_ceiling`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRequest {
    /// Target node to advance.
    pub node_id: NodeId,
    /// Upper coordinator coordinate ceiling for this step.
    pub target_ceiling: Position,
    /// Optional maximum single-quantum duration hint in picoseconds.
    pub max_quantum_ps: Option<U64>,
}

impl Validate for StepRequest {
    fn validate(&self) -> Result<(), ContractError> {
        self.target_ceiling.validate()?;
        if let Some(quantum) = self.max_quantum_ps
            && quantum.get() == 0
        {
            return Err(invalid("max_quantum_ps", "must be positive when present"));
        }
        Ok(())
    }
}

/// Reports the stop coordinate and summary from a completed [`StepRequest`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepResponse {
    /// Node that executed the step.
    pub node_id: NodeId,
    /// Coordinate reached when execution stopped.
    pub reached: Position,
    /// Classification of the stop boundary.
    pub stop_reason: StepStopReason,
    /// Backend-reported execution count (instructions, ticks, or windows).
    pub steps_executed: U64,
    /// Optional content-addressed state fingerprint at the stop boundary.
    pub state_hash: Option<HashRef>,
}

impl Validate for StepResponse {
    fn validate(&self) -> Result<(), ContractError> {
        self.reached.validate()?;
        if let Some(state_hash) = &self.state_hash {
            state_hash.validate()?;
        }
        Ok(())
    }
}

/// Requests an explicit pause boundary on an activated node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseRequest {
    /// Target node to pause.
    pub node_id: NodeId,
}

impl Validate for PauseRequest {
    fn validate(&self) -> Result<(), ContractError> {
        Ok(())
    }
}

/// Confirms a node is paused at `position`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseResponse {
    /// Node that is now paused.
    pub node_id: NodeId,
    /// Exact paused superdense coordinate.
    pub position: Position,
}

impl Validate for PauseResponse {
    fn validate(&self) -> Result<(), ContractError> {
        self.position.validate()
    }
}

/// Requests durable checkpoint capture of one paused node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureCheckpointRequest {
    /// Target node to checkpoint.
    pub node_id: NodeId,
    /// Stable checkpoint identifier assigned by the coordinator.
    pub checkpoint_id: Id,
    /// Whether to return a retrievable blob [`ContentRef`] alongside the manifest hash.
    pub include_blob: bool,
}

impl Validate for CaptureCheckpointRequest {
    fn validate(&self) -> Result<(), ContractError> {
        Ok(())
    }
}

/// Confirms checkpoint capture and returns its content-addressed identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureCheckpointResponse {
    /// Checkpointed node.
    pub node_id: NodeId,
    /// Checkpoint identifier echoed from the request.
    pub checkpoint_id: Id,
    /// Exact coordinate at which the checkpoint was captured.
    pub position: Position,
    /// BLAKE3 identity of the checkpoint manifest.
    pub manifest_hash: HashRef,
    /// Optional opaque checkpoint archive reference transferable via CNP/1 blobs.
    pub blob: Option<ContentRef>,
}

impl Validate for CaptureCheckpointResponse {
    fn validate(&self) -> Result<(), ContractError> {
        self.position.validate()?;
        self.manifest_hash.validate()?;
        if let Some(blob) = &self.blob {
            blob.validate()?;
        }
        Ok(())
    }
}

/// Restores one node to a previously captured checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreCheckpointRequest {
    /// Target node to restore.
    pub node_id: NodeId,
    /// Checkpoint identifier to restore.
    pub checkpoint_id: Id,
    /// Expected BLAKE3 manifest hash for fail-closed integrity verification.
    pub manifest_hash: HashRef,
    /// Optional opaque checkpoint blob reference required for restore.
    pub blob: Option<ContentRef>,
}

impl Validate for RestoreCheckpointRequest {
    fn validate(&self) -> Result<(), ContractError> {
        self.manifest_hash.validate()?;
        if let Some(blob) = &self.blob {
            blob.validate()?;
        }
        Ok(())
    }
}

/// Confirms checkpoint restore and reports the resumed coordinate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreCheckpointResponse {
    /// Restored node.
    pub node_id: NodeId,
    /// Restored checkpoint identifier.
    pub checkpoint_id: Id,
    /// Coordinate restored by the node.
    pub restored_position: Position,
}

impl Validate for RestoreCheckpointResponse {
    fn validate(&self) -> Result<(), ContractError> {
        self.restored_position.validate()
    }
}

/// Announces an incoming bounded streaming blob upload immediately following
/// this control frame on the stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPutHeader {
    /// Expected content identity and exact byte length of the following stream.
    pub content: ContentRef,
}

impl Validate for BlobPutHeader {
    fn validate(&self) -> Result<(), ContractError> {
        self.content.validate()
    }
}

/// Confirms a streaming blob upload was received and verified against its digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPutAck {
    /// Verified content identity of the stored blob.
    pub content: ContentRef,
}

impl Validate for BlobPutAck {
    fn validate(&self) -> Result<(), ContractError> {
        self.content.validate()
    }
}

/// Requests streaming download of a content-addressed blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobGetRequest {
    /// Digest identity of the requested blob.
    pub hash: HashRef,
}

impl Validate for BlobGetRequest {
    fn validate(&self) -> Result<(), ContractError> {
        self.hash.validate()
    }
}

/// Precedes the streamed chunk sequence sent in response to [`BlobGetRequest`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobGetHeader {
    /// Content identity and exact byte length of the streamed blob that follows.
    pub content: ContentRef,
}

impl Validate for BlobGetHeader {
    fn validate(&self) -> Result<(), ContractError> {
        self.content.validate()
    }
}

/// Requests clean shutdown of one node or the entire provider connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownRequest {
    /// Specific node to shut down, or `None` to shut down the entire provider.
    pub node_id: Option<NodeId>,
    /// Optional human-readable shutdown reason.
    pub reason: Option<String>,
}

impl Validate for ShutdownRequest {
    fn validate(&self) -> Result<(), ContractError> {
        if let Some(reason) = &self.reason {
            validate_nonempty_text(reason, "reason")?;
        }
        Ok(())
    }
}

/// Confirms clean shutdown completion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownResponse {
    /// Node shut down, or `None` for whole-provider shutdown.
    pub node_id: Option<NodeId>,
    /// True when teardown completed without leaked resources.
    pub clean: bool,
}

impl Validate for ShutdownResponse {
    fn validate(&self) -> Result<(), ContractError> {
        Ok(())
    }
}

/// Closed machine-readable error taxonomy returned in [`ErrorFrame`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnpErrorCode {
    /// Protocol framing, version, or canonical JSON violation.
    ProtocolViolation,
    /// Client attempted an operation before completing the CNP/1 handshake.
    HandshakeRequired,
    /// Requested node identifier is unknown to this provider.
    UnknownNode,
    /// Requested operation violates the node's lifecycle state machine.
    InvalidState,
    /// Requested timing ceiling or capability is unsupported or misaligned.
    TimingMismatch,
    /// Referenced checkpoint or blob does not exist or failed verification.
    NotFound,
    /// Payload or blob exceeded the negotiated byte cap.
    LimitExceeded,
    /// Host kernel or external backend capability is unavailable.
    CapabilityUnavailable,
    /// Internal provider execution or I/O failure.
    InternalError,
}

/// Structured fail-closed error reply returned over CNP/1.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorFrame {
    /// Machine-readable error classification.
    pub code: CnpErrorCode,
    /// Bounded diagnostic text explaining the failure.
    pub message: String,
    /// Whether retrying the identical request may succeed.
    pub retryable: bool,
}

impl Validate for ErrorFrame {
    fn validate(&self) -> Result<(), ContractError> {
        validate_nonempty_text(&self.message, "message")
    }
}

/// Discriminated CNP/1 message payload carried inside [`CnpEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CnpPayload {
    /// Opening client handshake.
    HandshakeRequest(HandshakeRequest),
    /// Opening server handshake reply.
    HandshakeResponse(HandshakeResponse),
    /// Whole-world activation barrier request.
    WorldActivationRequest(WorldActivationRequest),
    /// Whole-world activation barrier reply.
    WorldActivationResponse(WorldActivationResponse),
    /// Node execution step request.
    StepRequest(StepRequest),
    /// Node execution step reply.
    StepResponse(StepResponse),
    /// Node pause request.
    PauseRequest(PauseRequest),
    /// Node pause reply.
    PauseResponse(PauseResponse),
    /// Checkpoint capture request.
    CaptureCheckpointRequest(CaptureCheckpointRequest),
    /// Checkpoint capture reply.
    CaptureCheckpointResponse(CaptureCheckpointResponse),
    /// Checkpoint restore request.
    RestoreCheckpointRequest(RestoreCheckpointRequest),
    /// Checkpoint restore reply.
    RestoreCheckpointResponse(RestoreCheckpointResponse),
    /// Streaming blob upload header.
    BlobPutHeader(BlobPutHeader),
    /// Streaming blob upload acknowledgement.
    BlobPutAck(BlobPutAck),
    /// Streaming blob download request.
    BlobGetRequest(BlobGetRequest),
    /// Streaming blob download header.
    BlobGetHeader(BlobGetHeader),
    /// Node or provider shutdown request.
    ShutdownRequest(ShutdownRequest),
    /// Node or provider shutdown reply.
    ShutdownResponse(ShutdownResponse),
    /// Structured error frame.
    Error(ErrorFrame),
}

impl Validate for CnpPayload {
    fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::HandshakeRequest(value) => value.validate(),
            Self::HandshakeResponse(value) => value.validate(),
            Self::WorldActivationRequest(value) => value.validate(),
            Self::WorldActivationResponse(value) => value.validate(),
            Self::StepRequest(value) => value.validate(),
            Self::StepResponse(value) => value.validate(),
            Self::PauseRequest(value) => value.validate(),
            Self::PauseResponse(value) => value.validate(),
            Self::CaptureCheckpointRequest(value) => value.validate(),
            Self::CaptureCheckpointResponse(value) => value.validate(),
            Self::RestoreCheckpointRequest(value) => value.validate(),
            Self::RestoreCheckpointResponse(value) => value.validate(),
            Self::BlobPutHeader(value) => value.validate(),
            Self::BlobPutAck(value) => value.validate(),
            Self::BlobGetRequest(value) => value.validate(),
            Self::BlobGetHeader(value) => value.validate(),
            Self::ShutdownRequest(value) => value.validate(),
            Self::ShutdownResponse(value) => value.validate(),
            Self::Error(value) => value.validate(),
        }
    }
}

/// Top-level CNP/1 wire envelope transmitted as canonical JCS JSON inside a
/// length-prefixed Unix-socket frame.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CnpEnvelope {
    /// Envelope protocol version (must be [`CNP_PROTOCOL_VERSION`]).
    #[serde(deserialize_with = "deserialize_nonzero_u32")]
    pub version: Version,
    /// Caller-assigned request correlation identifier.
    pub request_id: U64,
    /// Strongly typed CNP/1 request, response, or error body.
    pub payload: CnpPayload,
}

impl CnpEnvelope {
    /// Constructs a CNP/1 envelope with version [`CNP_PROTOCOL_VERSION`].
    #[must_use]
    pub const fn new(request_id: u64, payload: CnpPayload) -> Self {
        Self {
            version: CNP_PROTOCOL_VERSION,
            request_id: U64::new(request_id),
            payload,
        }
    }

    /// Validates this envelope and encodes it as RFC 8785 canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if validation or canonical encoding fails.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        canonical_json(self)
    }

    /// Strictly parses, verifies canonical JCS encoding, deserializes, and
    /// validates a [`CnpEnvelope`] from wire bytes.
    ///
    /// # Errors
    ///
    /// Rejects non-canonical JSON, oversized frames, unknown fields, duplicate
    /// keys, unsupported versions, and local schema violations.
    pub fn from_canonical_json(bytes: &[u8], maximum_bytes: usize) -> Result<Self, ContractError> {
        let value = verify_canonical(bytes, maximum_bytes)?;
        let envelope = serde_json::from_value::<Self>(value)?;
        envelope.validate()?;
        Ok(envelope)
    }
}

impl Validate for CnpEnvelope {
    fn validate(&self) -> Result<(), ContractError> {
        if self.version != CNP_PROTOCOL_VERSION {
            return Err(invalid("version", "expected CNP/1 envelope version 1"));
        }
        self.payload.validate()
    }
}

fn validate_nonempty_text(value: &str, field: &'static str) -> Result<(), ContractError> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES {
        return Err(invalid(field, "expected 1..=4096 UTF-8 bytes"));
    }
    Ok(())
}
