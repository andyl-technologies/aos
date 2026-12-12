//! Error types for Terrane wire protocol encoding and decoding.

use terrane_authz::AuthzError;
use terrane_catalog::CatalogError;
use terrane_cbor::CborError;
use terrane_format::FormatError;
use terrane_pack::PackRefusal;
use thiserror::Error;

/// Error returned when encoding or decoding wire protocol bodies or status frames.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    /// Canonical CBOR encoding or decoding failed.
    #[error("canonical CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Authorization token or header codec failed.
    #[error("authz error: {0}")]
    Authz(#[from] AuthzError),

    /// Catalog, provenance, or WAL codec failed.
    #[error("catalog error: {0}")]
    Catalog(#[from] CatalogError),

    /// Underlying Terrane record format encoding or decoding failed.
    #[error("format error: {0}")]
    Format(#[from] FormatError),

    /// Pack or pack index encoding failed.
    #[error("pack error: {0}")]
    Pack(#[from] PackRefusal),

    /// A decoded CBOR body did not match the expected schema.
    #[error("invalid {kind} wire body layout")]
    InvalidLayout {
        /// Schema element whose structure was malformed.
        kind: &'static str,
    },

    /// A `has` response bitmap had the wrong byte length or non-zero padding bits.
    #[error("invalid has bitmap for {expected_count} identifiers")]
    InvalidBitmap {
        /// Expected number of bits in the bitmap.
        expected_count: usize,
    },

    /// An HTTP status or CBOR error code was outside the closed Terrane outcome table.
    #[error("unknown wire status {status} or error code {code}")]
    UnknownOutcome {
        /// HTTP status code.
        status: u16,
        /// Wire CBOR error code.
        code: u64,
    },
}
