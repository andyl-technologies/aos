//! Typed errors produced by `terrane-cached`.

use std::io;
use std::sync::Arc;

use aos_linux_fsverity::FsVerityError;
use aos_linux_project_quota::LinuxProjectQuotaError;
use terrane_cbor::CborError;
use terrane_core::content::ContentError;
use terrane_host_ipc::{IpcError, IpcErrorCode};
use terrane_tiers::TierError;
use thiserror::Error;

/// Failure returned by `terrane-cached` setup, storage, daemon, or IPC operations.
#[derive(Debug, Error)]
pub enum CacheDaemonError {
    /// Filesystem or socket I/O error.
    #[error("cache daemon I/O error ({operation}): {source}")]
    Io {
        /// Human-readable operation description.
        operation: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Canonical CBOR codec error (e.g. durable `state/leases`).
    #[error("CBOR codec error: {0}")]
    Cbor(#[from] CborError),

    /// Content manifest or chunk verification error.
    #[error("content error: {0}")]
    Content(#[from] ContentError),

    /// Upstream cache-tier or home-store fetch error.
    #[error("upstream tier error: {0}")]
    Tier(#[from] TierError),

    /// Project-quota setup error.
    #[error("project quota error: {0}")]
    Quota(#[from] LinuxProjectQuotaError),

    /// Kernel fs-verity measurement error.
    #[error("fs-verity error: {0}")]
    FsVerity(#[from] FsVerityError),

    /// Unix-socket IPC error.
    #[error("IPC error: {0}")]
    Ipc(#[from] IpcError),

    /// Sealer daemon returned a typed wire error.
    #[error("sealer rejected request ({code:?}): {message}")]
    SealerRejected {
        /// Wire error code reported by `terrane-seal`.
        code: IpcErrorCode,
        /// Error detail reported by `terrane-seal`.
        message: String,
    },

    /// Request lacked a valid live lease covering the target key.
    #[error("no live lease covers the requested key")]
    LeaseRequired,

    /// Caller lacked permission for the requested cache operation.
    #[error("permission denied: {detail}")]
    PermissionDenied {
        /// Diagnostic description.
        detail: String,
    },

    /// Requested handle, lease, chunk, or sealed file was not found.
    #[error("requested cache object not found: {detail}")]
    NotFound {
        /// Diagnostic description.
        detail: String,
    },

    /// Cache quota ceiling could not accommodate the reservation after bounded eviction.
    #[error("cache quota exceeded: unable to free {needed} bytes")]
    QuotaExceeded {
        /// Requested reservation bytes.
        needed: u64,
    },

    /// On-disk or fetched bytes failed cryptographic verification.
    #[error("content verification failed: {detail}")]
    IntegrityFailed {
        /// Diagnostic description.
        detail: String,
    },

    /// Invalid configuration or request argument.
    #[error("invalid cache request or configuration: {detail}")]
    InvalidArgument {
        /// Diagnostic description.
        detail: String,
    },

    /// Shared failure fanned out from a single-flight leader to waiting
    /// followers without losing the underlying error classification.
    #[error("{0}")]
    Shared(#[source] Arc<Self>),
}

impl CacheDaemonError {
    /// Maps this error to a canonical wire [`IpcErrorCode`].
    #[must_use]
    pub fn wire_code(&self) -> IpcErrorCode {
        match self {
            Self::LeaseRequired
            | Self::PermissionDenied { .. }
            | Self::Ipc(IpcError::UnauthorizedPeerUid { .. }) => IpcErrorCode::PermissionDenied,
            Self::NotFound { .. } => IpcErrorCode::NotFound,
            Self::QuotaExceeded { .. } => IpcErrorCode::QuotaExceeded,
            Self::IntegrityFailed { .. } | Self::FsVerity(_) => IpcErrorCode::IntegrityFailed,
            Self::InvalidArgument { .. } | Self::Ipc(_) => IpcErrorCode::InvalidRequest,
            Self::SealerRejected { code, .. } => *code,
            Self::Io { .. } | Self::Cbor(_) | Self::Content(_) | Self::Tier(_) | Self::Quota(_) => {
                IpcErrorCode::Internal
            }
            Self::Shared(inner) => inner.wire_code(),
        }
    }
}
