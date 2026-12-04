//! Error types for the read-only Terrane edge worker runtime and SigV4 presigner.

use terrane_format::FormatError;
use terrane_wire::WireError;
use thiserror::Error;

/// Error returned by [`crate::sigv4`] or [`crate::runtime::EdgeRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EdgeError {
    /// AWS SigV4 configuration or presign parameter was invalid.
    #[error("invalid SigV4 configuration: {reason}")]
    InvalidSigV4Config {
        /// Explanation of the invalid configuration value.
        reason: &'static str,
    },

    /// The read-only object-store bucket backend failed.
    #[error("bucket read failed: {detail}")]
    Bucket {
        /// Backend error description.
        detail: String,
    },

    /// Wire protocol serialization failed.
    #[error("wire codec error: {0}")]
    Wire(#[from] WireError),

    /// Store key or record format error.
    #[error("format error: {0}")]
    Format(#[from] FormatError),
}
