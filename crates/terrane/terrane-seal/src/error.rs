//! Typed errors produced by `terrane-seal`.

use std::io;

use aos_linux_fsverity::FsVerityError;
use terrane_host_ipc::{IpcError, IpcErrorCode};
use thiserror::Error;

/// Failure returned by [`crate::SealerDir`], [`crate::Sealer`], or the IPC server.
#[derive(Debug, Error)]
pub enum SealError {
    /// Filesystem or socket I/O error.
    #[error("sealer I/O error ({operation}): {source}")]
    Io {
        /// Human-readable operation description.
        operation: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Source descriptor reached EOF before delivering `claim_len` bytes.
    #[error("source descriptor EOF after {actual} bytes (claimed {expected})")]
    ShortRead {
        /// Claimed byte count.
        expected: u64,
        /// Actual bytes read before EOF.
        actual: u64,
    },

    /// Source descriptor contained more bytes than `claim_len`.
    #[error("source descriptor exceeded claimed length {claimed}")]
    OversizedInput {
        /// Claimed byte count.
        claimed: u64,
    },

    /// Request parameter or source file type was invalid.
    #[error("invalid sealer request: {detail}")]
    InvalidRequest {
        /// Human-readable description of the rejected parameter or descriptor.
        detail: &'static str,
    },

    /// Measured BLAKE3 `file_id` or byte length did not match the caller's claim.
    #[error("measured file content did not match claim")]
    ClaimMismatch,

    /// Staging file identity `(st_dev, st_ino)` changed between close and read-only reopen.
    #[error("staging file identity changed during reopen")]
    StagingIdentityChanged,

    /// Requested sealed or pending file was not found.
    #[error("sealed or pending object not found")]
    NotFound,

    /// Kernel fs-verity operation failed.
    #[error("fs-verity error: {0}")]
    FsVerity(#[from] FsVerityError),

    /// Unix-socket IPC framing, codec, or peer-authentication error.
    #[error("IPC error: {0}")]
    Ipc(#[from] IpcError),
}

impl SealError {
    /// Maps this error to a canonical wire [`IpcErrorCode`].
    #[must_use]
    pub const fn wire_code(&self) -> IpcErrorCode {
        match self {
            Self::ShortRead { .. } | Self::OversizedInput { .. } | Self::InvalidRequest { .. } => {
                IpcErrorCode::InvalidRequest
            }
            Self::ClaimMismatch | Self::StagingIdentityChanged => IpcErrorCode::IntegrityFailed,
            Self::NotFound => IpcErrorCode::NotFound,
            Self::FsVerity(FsVerityError::QuotaExceeded) => IpcErrorCode::QuotaExceeded,
            Self::FsVerity(_) => IpcErrorCode::IntegrityFailed,
            Self::Ipc(IpcError::UnauthorizedPeerUid { .. }) => IpcErrorCode::PermissionDenied,
            Self::Ipc(_) => IpcErrorCode::InvalidRequest,
            Self::Io { .. } => IpcErrorCode::Internal,
        }
    }
}
