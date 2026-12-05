//! Error types for Terrane authorization and token wire codecs.

use terrane_cbor::CborError;
use thiserror::Error;

/// Error returned when encoding, decoding, or signing Terrane tokens and proofs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthzError {
    /// Canonical CBOR encoding or decoding failed.
    #[error("canonical CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// A decoded CBOR structure did not match the required token or proof schema.
    #[error("invalid {kind} layout")]
    InvalidLayout {
        /// Schema element whose structure was malformed.
        kind: &'static str,
    },

    /// A text field violated RFC 8949 UTF-8 or protocol name rules.
    #[error("invalid UTF-8 or protocol name in {field}")]
    InvalidText {
        /// Field carrying invalid text bytes.
        field: &'static str,
    },

    /// A public key, signature, or nonce had an unexpected byte length.
    #[error("invalid {field} length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Field whose length was rejected.
        field: &'static str,
        /// Required byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },

    /// A token exceeded one of the wire denial-of-service bounds.
    #[error("token exceeds wire DoS limits: {reason}")]
    LimitExceeded {
        /// Description of the violated bound.
        reason: &'static str,
    },

    /// Base64url header text was malformed, padded, or had non-zero trailing bits.
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,

    /// An HTTP header value did not match the required scheme or structure.
    #[error("invalid {header} header")]
    InvalidHeader {
        /// HTTP header name.
        header: &'static str,
    },

    /// A token or proof failed well-formedness validation.
    #[error("token or proof is not well-formed")]
    NotWellFormed,
}
