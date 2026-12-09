//! Shared line-oriented wire parsing primitives for Crucible HTTP/2 RPC payloads.
//!
//! Both `crucible-control-client` and `crucible-control-server` parse the same
//! line-based wire format (`key=value` lines and pipe-delimited fields with
//! lowercase hex encodings). Centralizing the low-level header, line, integer,
//! boolean, hex, seed, session-reference, and content-hash parsers here keeps
//! request and response parsing byte-consistent across client and server.

use crucible_engine::{ContentHash, Seed};
use thiserror::Error;

use crate::lifecycle::{SessionId, SessionRef};

/// Typed error returned when parsing primitive HTTP/2 RPC wire fields fails.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum WireParseError {
    /// The wire payload contained no header line.
    #[error("empty RPC {kind}")]
    EmptyMessage {
        /// Message kind description (`"request"` or `"response"`).
        kind: &'static str,
    },
    /// The message header line did not match the expected RPC message name.
    #[error("unexpected RPC message header `{actual}`")]
    UnexpectedHeader {
        /// Header line observed on the wire.
        actual: String,
    },
    /// A required `prefix=value` line was absent.
    #[error("missing `{prefix}` line")]
    MissingLine {
        /// Required key prefix including `=`.
        prefix: String,
    },
    /// A line did not start with the required `prefix=`.
    #[error("expected `{prefix}` line, got `{actual}`")]
    UnexpectedLinePrefix {
        /// Required key prefix including `=`.
        prefix: String,
        /// Line observed on the wire.
        actual: String,
    },
    /// A required pipe-delimited field was absent.
    #[error("missing {label}")]
    MissingField {
        /// Human-readable field label.
        label: &'static str,
    },
    /// A line integer value failed to parse.
    #[error("invalid integer `{value}` for `{prefix}`: {detail}")]
    InvalidIntegerLine {
        /// Raw value string that failed to parse.
        value: String,
        /// Key prefix including `=`.
        prefix: &'static str,
        /// Underlying integer parse error detail.
        detail: String,
    },
    /// A field integer value failed to parse.
    #[error("invalid {label} `{value}`: {detail}")]
    InvalidIntegerField {
        /// Human-readable field label.
        label: &'static str,
        /// Raw value string that failed to parse.
        value: String,
        /// Underlying integer parse error detail.
        detail: String,
    },
    /// A line boolean value was neither `"true"` nor `"false"`.
    #[error("invalid bool `{value}` for `{prefix}`")]
    InvalidBoolLine {
        /// Raw value string observed on the wire.
        value: String,
        /// Key prefix including `=`.
        prefix: &'static str,
    },
    /// A field boolean value was neither `"true"` nor `"false"`.
    #[error("invalid {label} `{value}`")]
    InvalidBoolField {
        /// Human-readable field label.
        label: &'static str,
        /// Raw value string observed on the wire.
        value: String,
    },
    /// A hex-encoded byte sequence had an odd number of characters.
    #[error("hex string has odd length {len}")]
    OddHexLength {
        /// Observed hex string character length.
        len: usize,
    },
    /// A two-character hex pair failed to parse as a byte.
    #[error("invalid hex byte `{pair}`: {detail}")]
    InvalidHexByte {
        /// Two-character slice that failed hex decoding.
        pair: String,
        /// Underlying radix parse error detail.
        detail: String,
    },
    /// A fixed 32-byte hex field did not have length 64.
    #[error("{label} hex has length {len}")]
    InvalidHex32Length {
        /// Human-readable field label.
        label: &'static str,
        /// Observed hex string character length.
        len: usize,
    },
    /// A two-character pair inside a fixed 32-byte hex field failed to parse.
    #[error("invalid {label} hex `{pair}`: {detail}")]
    InvalidHex32Byte {
        /// Human-readable field label.
        label: &'static str,
        /// Two-character slice that failed hex decoding.
        pair: String,
        /// Underlying radix parse error detail.
        detail: String,
    },
    /// Decoded hex bytes were not valid UTF-8.
    #[error("invalid UTF-8 {label}: {detail}")]
    InvalidUtf8 {
        /// Human-readable field label.
        label: &'static str,
        /// Underlying UTF-8 error detail.
        detail: String,
    },
    /// A decoded content hash did not contain exactly 32 bytes.
    #[error("invalid {label} hex length {len}, expected 32 bytes")]
    InvalidContentHashLength {
        /// Human-readable field label.
        label: &'static str,
        /// Decoded byte length.
        len: usize,
    },
    /// A required field was explicitly encoded as `"none"`.
    #[error("missing required {label}")]
    MissingRequiredField {
        /// Human-readable field label.
        label: &'static str,
    },
}

impl From<WireParseError> for String {
    fn from(error: WireParseError) -> Self {
        error.to_string()
    }
}

/// Validates that the first wire line matches `expected`.
///
/// # Errors
///
/// Returns [`WireParseError::EmptyMessage`] when `line` is `None`, or
/// [`WireParseError::UnexpectedHeader`] when the header differs from `expected`.
pub fn expect_header(
    line: Option<&str>,
    expected: &'static str,
    empty_kind: &'static str,
) -> Result<(), WireParseError> {
    match line {
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(WireParseError::UnexpectedHeader {
            actual: actual.to_owned(),
        }),
        None => Err(WireParseError::EmptyMessage { kind: empty_kind }),
    }
}

/// Strips a required `prefix` from one wire line and returns the value suffix.
///
/// # Errors
///
/// Returns [`WireParseError::MissingLine`] when `line` is `None`, or
/// [`WireParseError::UnexpectedLinePrefix`] when the line does not start with
/// `prefix`.
pub fn parse_prefixed_line<'a>(
    line: Option<&'a str>,
    prefix: &str,
) -> Result<&'a str, WireParseError> {
    let Some(line) = line else {
        return Err(WireParseError::MissingLine {
            prefix: prefix.to_owned(),
        });
    };
    line.strip_prefix(prefix)
        .ok_or_else(|| WireParseError::UnexpectedLinePrefix {
            prefix: prefix.to_owned(),
            actual: line.to_owned(),
        })
}

/// Parses one `prefix=<u64>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or does not parse as a base-10 `u64`.
pub fn parse_u64_line(line: Option<&str>, prefix: &'static str) -> Result<u64, WireParseError> {
    let value = parse_prefixed_line(line, prefix)?;
    value
        .parse::<u64>()
        .map_err(|error| WireParseError::InvalidIntegerLine {
            value: value.to_owned(),
            prefix,
            detail: error.to_string(),
        })
}

/// Parses one `prefix=none|<u64>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or is neither `"none"` nor a valid base-10 `u64`.
pub fn parse_optional_u64_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<Option<u64>, WireParseError> {
    let value = parse_prefixed_line(line, prefix)?;
    if value == "none" {
        return Ok(None);
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|error| WireParseError::InvalidIntegerLine {
            value: value.to_owned(),
            prefix,
            detail: error.to_string(),
        })
}

/// Parses one required base-10 `u16` field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is `None` or not a valid `u16`.
pub fn parse_u16_field(value: Option<&str>, label: &'static str) -> Result<u16, WireParseError> {
    let value = value.ok_or(WireParseError::MissingField { label })?;
    value
        .parse::<u16>()
        .map_err(|error| WireParseError::InvalidIntegerField {
            label,
            value: value.to_owned(),
            detail: error.to_string(),
        })
}

/// Parses one required base-10 `u64` field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is `None` or not a valid `u64`.
pub fn parse_u64_field(value: Option<&str>, label: &'static str) -> Result<u64, WireParseError> {
    let value = value.ok_or(WireParseError::MissingField { label })?;
    value
        .parse::<u64>()
        .map_err(|error| WireParseError::InvalidIntegerField {
            label,
            value: value.to_owned(),
            detail: error.to_string(),
        })
}

/// Parses one required base-10 `usize` field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is `None` or not a valid `usize`.
pub fn parse_usize_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<usize, WireParseError> {
    let value = value.ok_or(WireParseError::MissingField { label })?;
    value
        .parse::<usize>()
        .map_err(|error| WireParseError::InvalidIntegerField {
            label,
            value: value.to_owned(),
            detail: error.to_string(),
        })
}

/// Parses one base-10 `i64` field.
///
/// # Errors
///
/// Returns [`WireParseError::InvalidIntegerField`] when `value` is not a valid `i64`.
pub fn parse_i64_field(value: &str, label: &'static str) -> Result<i64, WireParseError> {
    value
        .parse::<i64>()
        .map_err(|error| WireParseError::InvalidIntegerField {
            label,
            value: value.to_owned(),
            detail: error.to_string(),
        })
}

/// Parses one base-10 `u128` field.
///
/// # Errors
///
/// Returns [`WireParseError::InvalidIntegerField`] when `value` is not a valid `u128`.
pub fn parse_u128_field(value: &str, label: &'static str) -> Result<u128, WireParseError> {
    value
        .parse::<u128>()
        .map_err(|error| WireParseError::InvalidIntegerField {
            label,
            value: value.to_owned(),
            detail: error.to_string(),
        })
}

/// Parses one `prefix=true|false` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or carries a value other than `"true"` or `"false"`.
pub fn parse_bool_line(line: Option<&str>, prefix: &'static str) -> Result<bool, WireParseError> {
    match parse_prefixed_line(line, prefix)? {
        "true" => Ok(true),
        "false" => Ok(false),
        value => Err(WireParseError::InvalidBoolLine {
            value: value.to_owned(),
            prefix,
        }),
    }
}

/// Parses one `"true"` or `"false"` field value.
///
/// # Errors
///
/// Returns [`WireParseError::InvalidBoolField`] when `value` is neither
/// `"true"` nor `"false"`.
pub fn parse_bool_field(value: &str, label: &'static str) -> Result<bool, WireParseError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WireParseError::InvalidBoolField {
            label,
            value: other.to_owned(),
        }),
    }
}

/// Decodes an even-length hex string into raw bytes.
///
/// # Errors
///
/// Returns [`WireParseError::OddHexLength`] when `value.len()` is odd, or
/// [`WireParseError::InvalidHexByte`] when any byte pair is not valid hex.
pub fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, WireParseError> {
    if !value.len().is_multiple_of(2) {
        return Err(WireParseError::OddHexLength { len: value.len() });
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        let pair = &value[index..index + 2];
        bytes.push(u8::from_str_radix(pair, 16).map_err(|error| {
            WireParseError::InvalidHexByte {
                pair: pair.to_owned(),
                detail: error.to_string(),
            }
        })?);
    }
    Ok(bytes)
}

/// Decodes a 64-character hex string into a fixed 32-byte array.
///
/// # Errors
///
/// Returns [`WireParseError::InvalidHex32Length`] when `value.len() != 64`, or
/// [`WireParseError::InvalidHex32Byte`] when any byte pair is not valid hex.
pub fn parse_hex_32(value: &str, label: &'static str) -> Result<[u8; 32], WireParseError> {
    if value.len() != 64 {
        return Err(WireParseError::InvalidHex32Length {
            label,
            len: value.len(),
        });
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index.saturating_mul(2);
        let pair = &value[start..start.saturating_add(2)];
        *byte = u8::from_str_radix(pair, 16).map_err(|error| WireParseError::InvalidHex32Byte {
            label,
            pair: pair.to_owned(),
            detail: error.to_string(),
        })?;
    }
    Ok(bytes)
}

/// Decodes a hex-encoded UTF-8 string.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is not valid hex or does not decode
/// to valid UTF-8.
pub fn parse_hex_string(value: &str) -> Result<String, WireParseError> {
    String::from_utf8(parse_hex_bytes(value)?).map_err(|error| WireParseError::InvalidUtf8 {
        label: "hex string",
        detail: error.to_string(),
    })
}

/// Decodes one required hex-encoded UTF-8 field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is missing, invalid hex, or invalid UTF-8.
pub fn parse_hex_string_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<String, WireParseError> {
    let value = value.ok_or(WireParseError::MissingField { label })?;
    String::from_utf8(parse_hex_bytes(value)?).map_err(|error| WireParseError::InvalidUtf8 {
        label,
        detail: error.to_string(),
    })
}

/// Decodes one `prefix=<hex-utf8>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or carries invalid hex / UTF-8.
pub fn parse_hex_string_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<String, WireParseError> {
    parse_hex_string(parse_prefixed_line(line, prefix)?)
}

/// Decodes one `prefix=none|<hex-utf8>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or carries invalid hex / UTF-8.
pub fn parse_optional_hex_string_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<Option<String>, WireParseError> {
    match parse_prefixed_line(line, prefix)? {
        "none" => Ok(None),
        value => parse_hex_string(value).map(Some),
    }
}

/// Decodes a 64-character hex string into a [`Seed`].
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is not 64 valid hex characters.
pub fn parse_seed_hex(value: &str) -> Result<Seed, WireParseError> {
    Ok(Seed::from_bytes(parse_hex_32(value, "seed")?))
}

/// Parses one `prefix=<seed-hex>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or carries an invalid 32-byte seed hex string.
pub fn parse_seed_line(line: Option<&str>, prefix: &'static str) -> Result<Seed, WireParseError> {
    let value = parse_prefixed_line(line, prefix)?;
    parse_seed_hex(value)
}

/// Parses one required seed hex field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is missing or invalid seed hex.
pub fn parse_seed_field(value: Option<&str>, label: &'static str) -> Result<Seed, WireParseError> {
    let value = value.ok_or(WireParseError::MissingField { label })?;
    parse_seed_hex(value)
}

/// Parses the three-line `session-id=`, `epoch=`, `seed=` session reference block.
///
/// # Errors
///
/// Returns [`WireParseError`] when any of the three lines is missing or malformed.
pub fn parse_session_ref<'a, I>(lines: &mut I) -> Result<SessionRef, WireParseError>
where
    I: Iterator<Item = &'a str>,
{
    let id = parse_u64_line(lines.next(), "session-id=")?;
    let epoch = parse_u64_line(lines.next(), "epoch=")?;
    let seed = parse_seed_line(lines.next(), "seed=")?;
    Ok(SessionRef::new(SessionId::new(id), epoch, seed))
}

/// Parses one `prefix=<content-hash-hex>` wire line.
///
/// # Errors
///
/// Returns [`WireParseError`] when the line is missing, has the wrong prefix,
/// or does not contain a 32-byte hex content hash.
pub fn parse_content_hash_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<ContentHash, WireParseError> {
    let value = parse_prefixed_line(line, prefix)?;
    Ok(ContentHash {
        bytes: parse_hex_32(value, "content hash")?,
    })
}

/// Parses one `"none"` or 32-byte hex [`ContentHash`] field.
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is missing, invalid hex, or not 32 bytes.
pub fn parse_content_hash_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Option<ContentHash>, WireParseError> {
    match value.ok_or(WireParseError::MissingField { label })? {
        "none" => Ok(None),
        value => {
            let bytes = parse_hex_bytes(value)?;
            let bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
                WireParseError::InvalidContentHashLength {
                    label,
                    len: bytes.len(),
                }
            })?;
            Ok(Some(ContentHash { bytes }))
        }
    }
}

/// Parses one required 32-byte hex [`ContentHash`] field (rejecting `"none"`).
///
/// # Errors
///
/// Returns [`WireParseError`] when `value` is missing, `"none"`, invalid hex,
/// or not 32 bytes.
pub fn parse_required_content_hash_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<ContentHash, WireParseError> {
    parse_content_hash_field(value, label)?.ok_or(WireParseError::MissingRequiredField { label })
}
