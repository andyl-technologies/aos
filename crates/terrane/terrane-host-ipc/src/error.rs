//! Typed errors and wire error codes for host Unix-socket IPC.

use std::io;

use terrane_cbor::CborError;
use thiserror::Error;

/// Canonical wire error code carried in `Error` IPC responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u64)]
pub enum IpcErrorCode {
    /// Request parameters or message shape were invalid.
    InvalidRequest = 1,
    /// Caller lacked authorization or a valid live lease.
    PermissionDenied = 2,
    /// Requested object or handle does not exist.
    NotFound = 3,
    /// Quota or cache space limit prevented completing the request.
    QuotaExceeded = 4,
    /// Content verification or fs-verity check failed.
    IntegrityFailed = 5,
    /// Internal I/O or daemon failure.
    Internal = 6,
}

impl IpcErrorCode {
    /// Converts this error code to its canonical wire integer.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    /// Parses a canonical wire integer into an [`IpcErrorCode`].
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::InvalidRequest),
            2 => Some(Self::PermissionDenied),
            3 => Some(Self::NotFound),
            4 => Some(Self::QuotaExceeded),
            5 => Some(Self::IntegrityFailed),
            6 => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Failure produced by host IPC framing, codec, descriptor passing, or peer auth.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Underlying operating-system socket error.
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),

    /// Canonical CBOR encoding or decoding failed.
    #[error("IPC CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Peer closed the connection cleanly on a frame boundary.
    #[error("IPC peer closed connection")]
    Eof,

    /// Peer closed the connection mid-frame.
    #[error("IPC peer closed connection mid-frame")]
    UnexpectedEof,

    /// Frame length was zero or exceeded [`crate::MAX_IPC_FRAME`].
    #[error("invalid IPC frame length {len} (limit {limit})")]
    InvalidFrameLength {
        /// Observed frame length in bytes.
        len: usize,
        /// Maximum permitted frame length in bytes.
        limit: usize,
    },

    /// Kernel truncated ancillary control data (`MSG_CTRUNC`).
    #[error("IPC ancillary control message truncated by kernel")]
    AncillaryTruncated,

    /// Unexpected number of file descriptors arrived over `SCM_RIGHTS`.
    #[error("unexpected SCM_RIGHTS descriptor count: expected {expected}, got {actual}")]
    UnexpectedDescriptorCount {
        /// Expected descriptor count.
        expected: usize,
        /// Observed descriptor count.
        actual: usize,
    },

    /// Connected peer UID did not match the required UID from `SO_PEERCRED`.
    #[error("unauthorized peer UID {actual} (expected {expected})")]
    UnauthorizedPeerUid {
        /// Expected peer UID.
        expected: u32,
        /// Actual peer UID reported by `SO_PEERCRED`.
        actual: u32,
    },

    /// Decoded CBOR structure did not match any valid IPC message schema.
    #[error("invalid IPC message layout: {detail}")]
    InvalidMessage {
        /// Diagnostic description of the schema violation.
        detail: &'static str,
    },

    /// Remote daemon rejected the request with a typed wire error response.
    #[error("remote IPC error ({code:?}): {message}")]
    Remote {
        /// Wire error classification returned by the remote daemon.
        code: IpcErrorCode,
        /// Human-readable diagnostic message from the remote daemon.
        message: String,
    },
}
