//! CNP/1 wire transport over `SOCK_STREAM` Unix domain sockets, peer
//! credential verification, routing state machines, and reference backend
//! providers (`gem5 + DMTCP` and opt-in `KVM quantized`).
//!
//! # Wire framing
//!
//! Each control message on the stream is framed as:
//!
//! ```text
//! u32be(payload_len) || canonical_jcs_json_envelope[payload_len]
//! ```
//!
//! Bounded streaming blob transfers immediately follow a `BlobPutHeader` or
//! `BlobGetHeader` frame using chunked framing terminated by a zero-length
//! chunk:
//!
//! ```text
//! ( u32be(chunk_len) || chunk_bytes[chunk_len] )* || u32be(0)
//! ```
//!
//! Every frame length and cumulative blob byte count is verified against the
//! negotiated ceilings before allocating memory, and streamed blob bytes are
//! incrementally hashed with domain-separated BLAKE3-256 (`cnp.blob.v1`) and
//! fail closed on mismatch.
//!
//! # Module map
//!
//! - [`framing`]: synchronous and asynchronous CNP/1 frame and streaming blob
//!   codecs with hard byte ceilings.
//! - [`peer_cred`]: Linux/Unix `SO_PEERCRED` verification policies.
//! - [`handler`]: [`CnpServiceHandler`], [`CnpRouter`], and the handshake/ready/
//!   shutdown session state machine.
//! - [`sync_endpoint`]: blocking [`CnpClient`] and [`CnpServer`] over
//!   `std::os::unix::net`.
//! - [`async_endpoint`]: Tokio [`AsyncCnpClient`] and [`AsyncCnpServer`] over
//!   `tokio::net`.
//! - [`providers`]: reference `gem5 + DMTCP` and opt-in `KVM quantized`
//!   simulation node providers.

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod async_endpoint;
pub mod framing;
pub mod handler;
pub mod peer_cred;
pub mod providers;
pub mod sync_endpoint;

pub use async_endpoint::{AsyncCnpClient, AsyncCnpServer, AsyncCnpServerHandle};
pub use framing::{
    DEFAULT_BLOB_CHUNK_BYTES, DEFAULT_MAX_BLOB_BYTES, DEFAULT_MAX_FRAME_BYTES, HARD_MAX_BLOB_BYTES,
    HARD_MAX_FRAME_BYTES, TransportLimits, read_blob_async, read_blob_sync, read_frame_async,
    read_frame_sync, write_blob_async, write_blob_sync, write_frame_async, write_frame_sync,
};
pub use handler::{
    CnpEnvelopeObservation, CnpEnvelopeObserver, CnpRouter, CnpServiceHandler, SessionPhase,
    SessionState, cnp_payload_method_name, dispatch_control_envelope,
    dispatch_control_envelope_observed,
};
pub use peer_cred::{
    PeerCredPolicy, PeerCredentials, verify_peer_cred_async, verify_peer_cred_sync,
};
pub use sync_endpoint::{CnpClient, CnpServer, CnpServerHandle};

use crucible_node_format::{CnpErrorCode, ContractError, ErrorFrame};

/// Errors reported by CNP/1 transport endpoints, framing, and providers.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Underlying operating system or socket I/O error.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Contract schema, validation, or canonical JSON violation.
    #[error("contract validation error: {0}")]
    Contract(#[from] ContractError),

    /// Wire frame violated length framing, zero-length rejection, or ceiling.
    #[error("frame length violation: {reason}")]
    FrameLimit {
        /// Explains the framing rejection.
        reason: String,
    },

    /// Streaming blob exceeded byte cap or failed length/BLAKE3 verification.
    #[error("blob verification error: {reason}")]
    BlobVerification {
        /// Explains the blob verification failure.
        reason: String,
    },

    /// Peer failed `SO_PEERCRED` authorization policy.
    #[error("peer credential rejected: {reason}")]
    PeerCredentialRejected {
        /// Explains why the peer credentials were refused.
        reason: String,
    },

    /// Request arrived in the wrong protocol phase or carried an unexpected reply.
    #[error("protocol state error: {reason}")]
    ProtocolState {
        /// Explains the state machine violation.
        reason: String,
    },

    /// Remote peer returned a structured CNP/1 [`ErrorFrame`].
    #[error("remote CNP error ({code:?}): {message}")]
    RemoteError {
        /// Machine-readable error code returned by the peer.
        code: CnpErrorCode,
        /// Diagnostic text returned by the peer.
        message: String,
        /// Whether the peer marked the error retryable.
        retryable: bool,
    },

    /// Provider backend execution or capability check failed.
    #[error("provider error: {reason}")]
    Provider {
        /// Explains the provider failure.
        reason: String,
    },

    /// Requested provider operation is not implemented or unavailable on this host.
    #[error("capability unavailable: {reason}")]
    CapabilityUnavailable {
        /// Explains why the capability is unavailable.
        reason: String,
    },
}

impl TransportError {
    /// Converts a local [`TransportError`] into a wire [`ErrorFrame`].
    #[must_use]
    pub fn to_error_frame(&self) -> ErrorFrame {
        match self {
            Self::Contract(err) => ErrorFrame {
                code: CnpErrorCode::ProtocolViolation,
                message: err.to_string(),
                retryable: false,
            },
            Self::FrameLimit { reason } | Self::BlobVerification { reason } => ErrorFrame {
                code: CnpErrorCode::LimitExceeded,
                message: reason.clone(),
                retryable: false,
            },
            Self::ProtocolState { reason } => ErrorFrame {
                code: CnpErrorCode::InvalidState,
                message: reason.clone(),
                retryable: false,
            },
            Self::RemoteError {
                code,
                message,
                retryable,
            } => ErrorFrame {
                code: *code,
                message: message.clone(),
                retryable: *retryable,
            },
            Self::PeerCredentialRejected { reason } => ErrorFrame {
                code: CnpErrorCode::ProtocolViolation,
                message: reason.clone(),
                retryable: false,
            },
            Self::Provider { reason } => ErrorFrame {
                code: CnpErrorCode::InternalError,
                message: reason.clone(),
                retryable: false,
            },
            Self::CapabilityUnavailable { reason } => ErrorFrame {
                code: CnpErrorCode::CapabilityUnavailable,
                message: reason.clone(),
                retryable: false,
            },
            Self::Io(err) => ErrorFrame {
                code: CnpErrorCode::InternalError,
                message: err.to_string(),
                retryable: false,
            },
        }
    }
}
