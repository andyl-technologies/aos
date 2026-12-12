//! Error types for Terrane object store operations and backends.

use terrane_authz::AuthzError;
use terrane_catalog::CatalogError;
use terrane_format::FormatError;
use terrane_format::keys::KeyClass;
use terrane_wire::{Outcome, WireError};
use thiserror::Error;

/// Failure returned by an [`crate::backend::ObjectStore`],
/// [`crate::backend::TypedStore`], or gateway HTTP client operation.
#[derive(Debug, Error)]
pub enum StoreError {
    /// A mutating request was attempted on a store opened in [`crate::model::OpenMode::ReadOnly`].
    #[error("store is opened read-only; mutations are refused")]
    ReadOnly,

    /// A request violated the key's [`KeyClass`] discipline (`Terrane.Store.KeyClass.permits`).
    #[error("key `{key}` (class {class:?}) does not permit operation `{operation}`")]
    KeyClassViolation {
        /// Canonical key string.
        key: String,
        /// The key's storage discipline class.
        class: KeyClass,
        /// Attempted operation name.
        operation: &'static str,
    },

    /// A non-probe caller attempted to address a `PROBE/<nonce>` key through [`crate::backend::TypedStore`].
    #[error("probe keys are reserved exclusively for the startup capability probe")]
    ProbeKeyForbidden,

    /// Key validation or record format encoding/decoding failed.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// Authorization token or proof signing failed.
    #[error(transparent)]
    Authz(#[from] AuthzError),

    /// Catalog, provenance, or WAL codec failed.
    #[error(transparent)]
    Catalog(#[from] CatalogError),

    /// Wire protocol body decoding or encoding failed.
    #[error(transparent)]
    Wire(#[from] WireError),

    /// A filesystem or OS I/O error occurred.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A `rustix` system call returned an errno value.
    #[error("syscall `{operation}` failed with errno {code}")]
    Errno {
        /// Name of the failing system call.
        operation: &'static str,
        /// Raw POSIX errno code.
        code: i32,
    },

    /// An S3-compatible object store call failed.
    #[error("S3 `{operation}` failed: {message}")]
    S3 {
        /// S3 API operation name.
        operation: &'static str,
        /// Diagnostic message.
        message: String,
    },

    /// An HTTP gateway request failed.
    #[error("HTTP gateway error (status={status:?}): {message}")]
    Http {
        /// HTTP status code, if a response was received.
        status: Option<u16>,
        /// Diagnostic message.
        message: String,
    },

    /// The HTTP gateway returned a decoded Terrane wire error [`Outcome`].
    #[error("gateway returned error outcome {outcome:?} (status={status})")]
    GatewayOutcome {
        /// HTTP status code returned by the gateway.
        status: u16,
        /// Decoded canonical CBOR wire outcome.
        outcome: Outcome,
    },

    /// A WAL append failed with a transient status or transport error; callers
    /// MUST re-read the writer's WAL head (`GET /v1/<domain>/wal/<writer>`)
    /// before deciding whether to retry (`Terrane.Wire.Advice.reread`).
    #[error(
        "WAL write outcome uncertain (status={status:?}, retry_after={retry_after_secs:?}): {message}; re-read WAL head before retrying"
    )]
    WalWriteReread {
        /// HTTP status code, if a response was received.
        status: Option<u16>,
        /// Optional retry delay from `503 Unavailable(secs)`.
        retry_after_secs: Option<u64>,
        /// Diagnostic detail.
        message: String,
    },

    /// Legacy ref write uncertainty error (retired during WAL/catalog migration).
    #[deprecated(note = "legacy ref path; deleted during WAL/catalog stack migration")]
    #[error(
        "ref write outcome uncertain (status={status:?}, retry_after={retry_after_secs:?}): {message}; re-read ref before retrying"
    )]
    RefWriteReread {
        /// HTTP status code, if a response was received.
        status: Option<u16>,
        /// Optional retry delay from `503 Unavailable(secs)`.
        retry_after_secs: Option<u64>,
        /// Diagnostic detail.
        message: String,
    },

    /// A server timestamp or HTTP `Date` header could not be parsed.
    #[error("invalid server timestamp header `{header}`")]
    InvalidTimestamp {
        /// Raw header text.
        header: String,
    },

    /// A backend returned a structurally invalid response.
    #[error("invalid backend response: {message}")]
    InvalidResponse {
        /// Diagnostic detail.
        message: String,
    },

    /// A storage key path was invalid for the target backend.
    #[error("invalid backend key `{key}`: {reason}")]
    InvalidBackendKey {
        /// Raw key string.
        key: String,
        /// Reason the key was rejected.
        reason: &'static str,
    },

    /// Random nonce acquisition failed.
    #[error("failed to acquire random nonce: {message}")]
    Entropy {
        /// Diagnostic detail.
        message: String,
    },
}

impl StoreError {
    /// Converts a [`rustix::io::Errno`] into [`StoreError::Errno`].
    #[must_use]
    pub fn from_errno(operation: &'static str, errno: rustix::io::Errno) -> Self {
        Self::Errno {
            operation,
            code: errno.raw_os_error(),
        }
    }
}
