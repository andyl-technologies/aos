//! Error types for strict deterministic CBOR encoding and decoding.

use thiserror::Error;

/// Failure returned when encoding or decoding canonical Terrane CBOR.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CborError {
    /// Input ended before a header, argument, payload, or container completed.
    #[error("unexpected end of CBOR input")]
    UnexpectedEof,

    /// Input contained a CBOR major type outside `{0, 2, 3, 4, 5}`.
    #[error("unsupported CBOR major type {major}")]
    UnsupportedMajorType {
        /// The 3-bit CBOR major type encountered.
        major: u8,
    },

    /// Input contained an additional-info value of 28 or greater (reserved or indefinite length).
    #[error("invalid CBOR additional info {info}")]
    InvalidAdditionalInfo {
        /// The 5-bit additional-info field encountered.
        info: u8,
    },

    /// Integer argument was not encoded in its shortest canonical form.
    #[error("non-canonical CBOR integer encoding: info {info} for value {value}")]
    NonCanonicalInteger {
        /// The 5-bit additional-info field that was wider than necessary.
        info: u8,
        /// The decoded argument value.
        value: u64,
    },

    /// Map keys were not strictly ascending (either duplicate or out of order).
    #[error("CBOR map keys are not strictly ascending: {previous} followed by {current}")]
    NonAscendingMapKey {
        /// The preceding map key.
        previous: u64,
        /// The offending key that was not strictly greater than `previous`.
        current: u64,
    },

    /// A map key did not have major type 0 (unsigned integer).
    #[error("CBOR map key must be an unsigned integer, found major type {major}")]
    NonUintMapKey {
        /// The major type found where a uint map key was required.
        major: u8,
    },

    /// One or more bytes remained after decoding the root CBOR item.
    #[error("trailing bytes after root CBOR item ({remaining} remaining)")]
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        remaining: usize,
    },

    /// Container nesting exceeded the configured maximum depth.
    #[error("CBOR nesting depth exceeded maximum of {max_depth}")]
    DepthLimitExceeded {
        /// The maximum permitted nesting depth.
        max_depth: usize,
    },

    /// A declared byte, text, array, or map length cannot fit in the remaining input bytes.
    #[error("CBOR item length {declared} exceeds remaining input ({remaining} bytes)")]
    LengthExceedsInput {
        /// The length or item count declared by the CBOR head.
        declared: u64,
        /// The number of bytes remaining in the input slice.
        remaining: usize,
    },

    /// A [`crate::CborValue::Text`] payload was not valid UTF-8, or was not a text value.
    #[error("CBOR value is not valid UTF-8 text")]
    InvalidUtf8,

    /// A streaming decoder expected one valid CBOR major type but encountered another.
    #[error("unexpected CBOR major type: expected {expected}, found {actual}")]
    UnexpectedMajorType {
        /// Expected CBOR major type.
        expected: u8,
        /// Actual CBOR major type encountered.
        actual: u8,
    },
}
