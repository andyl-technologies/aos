//! Error types for Terrane catalog CBOR codecs, headers, and verification.

use thiserror::Error;

/// Error returned when encoding, decoding, or validating catalog structures.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// Underlying canonical CBOR codec error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] terrane_cbor::CborError),

    /// Authorization token or header codec error.
    #[error("authorization error: {0}")]
    Authz(#[from] terrane_authz::AuthzError),

    /// Format-layer codec or key error.
    #[error("format error: {0}")]
    Format(#[from] terrane_format::FormatError),

    /// CBOR structure does not match the expected layout for `kind`.
    #[error("invalid CBOR layout for {kind}")]
    InvalidLayout {
        /// Name of the expected catalog layout.
        kind: &'static str,
    },

    /// Decoded or supplied catalog value violates a structural invariant.
    #[error("malformed catalog value for {kind}")]
    MalformedValue {
        /// Name of the catalog value that failed validation.
        kind: &'static str,
    },

    /// Invalid HTTP selector header framing or size limit violation.
    #[error("invalid selector header: {reason}")]
    InvalidHeader {
        /// Short explanation of why the header was rejected.
        reason: &'static str,
    },
}
