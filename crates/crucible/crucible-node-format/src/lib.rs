//! Portable scalar values, canonical JSON encoding, BLAKE3 identities, timing
//! schemas, and CNP/1 wire frames for the Crucible Universal Simulation Node
//! Contract.
//!
//! # Module map
//!
//! - [`values`]: bounded ASCII identifiers (`Id`, `IdSet`, `NodeId`,
//!   `ExecutionOwnerId`, `CaptureOwnerId`), decimal-string 64-bit wire integers
//!   (`U64`, `I64`, `Tick`), and BLAKE3 content/hash references (`HashRef`,
//!   `ContentRef`).
//! - [`canonical`]: strict bounded JSON parsing, RFC 8785 (JCS) canonical JSON
//!   serialization, and domain-separated BLAKE3-256 content addressing.
//! - [`timing`]: superdense coordinates (`Phase`, `Position`), regular quantum
//!   grids (`QuantumGrid`), and exact versus quantized timing capability
//!   schemas (`ExactTiming`, `QuantizedTiming`, `TimingModel`).
//! - [`frames`]: closed CNP/1 protocol envelopes and request/response records
//!   for handshake, world activation, stepping, pause, checkpoints, blob
//!   transfers, and shutdown.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod canonical;
pub mod frames;
pub mod timing;
pub mod values;

pub use canonical::{
    DEFAULT_MAX_JSON_DEPTH, canonical_json, canonical_json_value, content_ref, decode, frame, hash,
    json_hash, parse_json, parse_json_with_depth, verify_canonical,
};
pub use frames::{
    BlobGetHeader, BlobGetRequest, BlobPutAck, BlobPutHeader, CaptureCheckpointRequest,
    CaptureCheckpointResponse, CnpEnvelope, CnpErrorCode, CnpPayload, ErrorFrame, HandshakeRequest,
    HandshakeResponse, NodeDescriptor, PauseRequest, PauseResponse, ProviderKind,
    RestoreCheckpointRequest, RestoreCheckpointResponse, ShutdownRequest, ShutdownResponse,
    StepRequest, StepResponse, StepStopReason, WorldActivationRequest, WorldActivationResponse,
};
pub use timing::{
    EXACT_ORDERING_PROFILE, ExactTiming, Phase, Position, QuantizedTiming, QuantumGrid,
    QuantumGridSpec, TimingModel,
};
pub use values::{
    BLAKE3_ALGORITHM, BLOB_HASH_DOMAIN, CaptureOwnerId, ContentRef, ExecutionOwnerId, HashRef, I64,
    Id, IdSet, MAX_ARRAY_ELEMENTS, MAX_DOMAIN_BYTES, MAX_ID_BYTES, MAX_MEDIA_TYPE_BYTES, NodeId,
    Tick, U64, Version, validate_domain, validate_ids, validate_sorted,
};

/// Wire protocol identifier for Crucible Node Protocol version 1.
pub const CNP_PROTOCOL_NAME: &str = "CNP/1";

/// Numeric protocol edition for Crucible Node Protocol version 1.
pub const CNP_PROTOCOL_VERSION: Version = 1;

/// Reports a local schema, canonicalization, or arithmetic violation.
#[derive(Debug, thiserror::Error)]
pub enum ContractError {
    /// A field violates its closed schema, bounds, or canonical encoding.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// Names the rejected field or invariant.
        field: &'static str,
        /// Explains why the value was rejected.
        reason: String,
    },

    /// Checked integer or timeline arithmetic overflowed.
    #[error("contract arithmetic overflow")]
    Overflow,

    /// Underlying JSON serialization or deserialization failed.
    #[error("invalid contract JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validates local schema invariants on a portable CNP/1 record.
///
/// Local validation checks syntax, closed vocabularies, bounds, and ordering
/// without resolving external content references or authenticating peer
/// authority.
pub trait Validate {
    /// Checks all local invariants on `self`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] when any field violates its bounds, ordering,
    /// or cross-field invariant.
    fn validate(&self) -> Result<(), ContractError>;
}

pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}
