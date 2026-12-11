//! Shared error type for Terrane wire-format encoding, decoding, and validation.

use terrane_cbor::CborError;
use terrane_core::ident::IdentError;
use thiserror::Error;

/// Failure returned when encoding, decoding, signing, or verifying Terrane format objects.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FormatError {
    /// Underlying canonical CBOR codec error.
    #[error("CBOR codec error: {0}")]
    Cbor(#[from] CborError),

    /// Digest or lowercase hexadecimal parsing error.
    #[error("identifier error: {0}")]
    Ident(#[from] IdentError),

    /// Decoded CBOR value did not match the expected object layout.
    #[error("invalid {kind} layout")]
    InvalidLayout {
        /// Object kind whose layout check failed.
        kind: &'static str,
    },

    /// Text field was not valid UTF-8.
    #[error("invalid UTF-8 in {field}")]
    InvalidUtf8 {
        /// Name of the field carrying invalid UTF-8.
        field: &'static str,
    },

    /// Fixed-size byte string had an unexpected length.
    #[error("invalid byte length for {field}: expected {expected}, got {actual}")]
    InvalidLength {
        /// Field name.
        field: &'static str,
        /// Required byte count.
        expected: usize,
        /// Observed byte count.
        actual: usize,
    },

    /// An inner directory node declared an invalid level outside `1..=16`.
    #[error("inner directory node must have level in 1..=16")]
    InvalidNodeLevel,

    /// A directory node held more than the maximum allowed 1024 items.
    #[error("directory node item count {count} exceeds maximum {max}")]
    NodeTooLarge {
        /// Observed item count.
        count: usize,
        /// Maximum permitted item count.
        max: usize,
    },

    /// Entry count or timestamp arithmetic overflowed `u64`.
    #[error("integer arithmetic overflow in {context}")]
    Overflow {
        /// Operation or field that overflowed.
        context: &'static str,
    },

    /// A fetched tree node was absent from the backing store.
    #[error("referenced tree node not found")]
    NodeNotFound,

    /// A fetched tree node's bytes did not hash to the requested identifier.
    #[error("fetched tree node failed digest verification")]
    NodeDigestMismatch,

    /// A fetched tree violated canonical Prolly shaping, ordering, or summary invariants.
    #[error("non-canonical directory tree: {reason}")]
    NonCanonicalTree {
        /// Specific canonicality invariant that failed.
        reason: &'static str,
    },

    /// Directory nesting exceeded the caller-supplied maximum depth.
    #[error("directory tree depth limit exceeded")]
    TreeDepthExceeded,

    /// Total materialized tree nodes exceeded the caller-supplied maximum budget.
    #[error("materialized directory tree exceeded maximum node budget of {max}")]
    TreeNodeLimitExceeded {
        /// Maximum permitted materialized tree nodes.
        max: usize,
    },

    /// A store key or domain failed grammar validation.
    #[error("invalid store key or domain: {reason}")]
    InvalidKey {
        /// Reason the key or domain was rejected.
        reason: &'static str,
    },

    /// A `STORE` record carried an unsupported format version.
    #[error("unsupported STORE format version {version} (expected 1)")]
    UnsupportedStoreFormat {
        /// Observed format version number.
        version: u64,
    },

    /// A ref log entry's commit metadata disagreed with its ref record target.
    #[error("log entry commit metadata disagrees with ref target")]
    LogEntryMismatch,

    /// A signing or verification key had an invalid length or encoding.
    #[error("invalid signing key: {reason}")]
    InvalidKeyMaterial {
        /// Reason the key material was rejected.
        reason: &'static str,
    },
}
