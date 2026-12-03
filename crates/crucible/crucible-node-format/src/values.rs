//! Bounded CNP/1 identifiers, decimal-string 64-bit integers, and BLAKE3
//! content references.
//!
//! ```json
//! {
//!   "node_id": "node/qemu-0",
//!   "time_ps": "1000000",
//!   "hash": {
//!     "algorithm": "blake3-256",
//!     "domain": "cnp.blob.v1",
//!     "digest": "0000000000000000000000000000000000000000000000000000000000000000"
//!   }
//! }
//! ```

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ContractError, Validate, invalid};

/// Maximum number of elements permitted in any portable CNP/1 array.
pub const MAX_ARRAY_ELEMENTS: usize = 65_536;

/// Maximum validated ASCII byte length of an [`Id`].
pub const MAX_ID_BYTES: usize = 128;

/// Maximum validated ASCII byte length of a BLAKE3 hash domain label.
pub const MAX_DOMAIN_BYTES: usize = 128;

/// Maximum validated ASCII byte length of a content media-type label.
pub const MAX_MEDIA_TYPE_BYTES: usize = 128;

/// Canonical digest algorithm identifier required on every [`HashRef`].
pub const BLAKE3_ALGORITHM: &str = "blake3-256";

/// Canonical hash domain used for opaque streaming blobs in [`ContentRef`].
pub const BLOB_HASH_DOMAIN: &str = "cnp.blob.v1";

/// Positive integer schema or protocol version number.
pub type Version = u32;

/// Picosecond timeline coordinate encoded as a canonical base-10 string.
pub type Tick = U64;

/// Strictly ascending, duplicate-free list of bounded identifiers.
pub type IdSet = Vec<Id>;

/// Bounded ASCII identifier matching `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct Id(String);

impl Id {
    /// Constructs a validated bounded ASCII identifier.
    ///
    /// # Errors
    ///
    /// Rejects empty identifiers, identifiers longer than [`MAX_ID_BYTES`], and
    /// characters outside `[A-Za-z0-9][A-Za-z0-9._:/-]*`.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        if !Self::is_valid_str(&value) {
            return Err(invalid(
                "id",
                "expected 1..=128 ASCII bytes matching [A-Za-z0-9][A-Za-z0-9._:/-]*",
            ));
        }
        Ok(Self(value))
    }

    /// Reports whether `value` conforms to the identifier grammar.
    #[must_use]
    pub fn is_valid_str(value: &str) -> bool {
        let mut bytes = value.bytes();
        value.len() <= MAX_ID_BYTES
            && bytes
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for Id {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

macro_rules! typed_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Id);

        impl $name {
            /// Constructs a validated typed identifier.
            ///
            /// # Errors
            ///
            /// Returns [`ContractError`] when `value` violates [`Id`] syntax.
            pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
                Ok(Self(Id::new(value)?))
            }

            /// Wraps an already-validated [`Id`].
            #[must_use]
            pub const fn from_id(id: Id) -> Self {
                Self(id)
            }

            /// Returns the underlying [`Id`].
            #[must_use]
            pub const fn as_id(&self) -> &Id {
                &self.0
            }

            /// Returns the identifier text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl From<Id> for $name {
            fn from(id: Id) -> Self {
                Self(id)
            }
        }

        impl From<$name> for Id {
            fn from(typed: $name) -> Self {
                typed.0
            }
        }

        impl FromStr for $name {
            type Err = ContractError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }
    };
}

typed_id!(
    /// Identifies one logical simulation node within a world.
    NodeId
);

typed_id!(
    /// Identifies the indivisible execution owner driving one or more nodes.
    ExecutionOwnerId
);

typed_id!(
    /// Identifies the indivisible checkpoint capture owner for one or more nodes.
    CaptureOwnerId
);

/// Unsigned 64-bit integer serialized as a canonical base-10 JSON string to
/// preserve full 64-bit precision across IEEE-754 JSON parsers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct U64(u64);

impl U64 {
    /// Zero constant.
    pub const ZERO: Self = Self(0);

    /// Wraps a raw `u64`.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the raw `u64` value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Performs checked addition.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] if the sum exceeds `u64::MAX`.
    pub fn checked_add(self, rhs: Self) -> Result<Self, ContractError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(ContractError::Overflow)
    }

    /// Performs checked subtraction.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] if `rhs > self`.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, ContractError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(ContractError::Overflow)
    }

    /// Performs checked multiplication.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] if the product exceeds `u64::MAX`.
    pub fn checked_mul(self, rhs: Self) -> Result<Self, ContractError> {
        self.0
            .checked_mul(rhs.0)
            .map(Self)
            .ok_or(ContractError::Overflow)
    }
}

impl fmt::Display for U64 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl From<u64> for U64 {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<U64> for u64 {
    fn from(value: U64) -> Self {
        value.0
    }
}

impl FromStr for U64 {
    type Err = ContractError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !is_canonical_unsigned_decimal(text) {
            return Err(invalid("u64", "expected canonical base-10 string"));
        }
        let value = text
            .parse::<u64>()
            .map_err(|_| invalid("u64", "integer outside unsigned 64-bit range"))?;
        Ok(Self(value))
    }
}

impl Serialize for U64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for U64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Signed 64-bit integer serialized as a canonical base-10 JSON string.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct I64(i64);

impl I64 {
    /// Wraps a raw `i64`.
    #[must_use]
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// Returns the raw `i64` value.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// Performs checked addition.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] on signed overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, ContractError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(ContractError::Overflow)
    }
}

impl fmt::Display for I64 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl From<i64> for I64 {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

impl From<I64> for i64 {
    fn from(value: I64) -> Self {
        value.0
    }
}

impl FromStr for I64 {
    type Err = ContractError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let canonical = if let Some(rest) = text.strip_prefix('-') {
            rest != "0" && is_canonical_unsigned_decimal(rest)
        } else {
            is_canonical_unsigned_decimal(text)
        };
        if !canonical {
            return Err(invalid("i64", "expected canonical signed base-10 string"));
        }
        let value = text
            .parse::<i64>()
            .map_err(|_| invalid("i64", "integer outside signed 64-bit range"))?;
        Ok(Self(value))
    }
}

impl Serialize for I64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for I64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Domain-separated BLAKE3-256 content identity.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashRef {
    /// Digest algorithm, fixed to [`BLAKE3_ALGORITHM`].
    pub algorithm: String,
    /// Domain separation label (for example `cnp.blob.v1`).
    pub domain: String,
    /// 64 lowercase hexadecimal characters representing the 32-byte digest.
    pub digest: String,
}

impl Validate for HashRef {
    fn validate(&self) -> Result<(), ContractError> {
        if self.algorithm != BLAKE3_ALGORITHM {
            return Err(invalid("algorithm", "expected blake3-256"));
        }
        validate_domain(&self.domain)?;
        if self.digest.len() != 64
            || !self
                .digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid("digest", "expected 64 lowercase hex characters"));
        }
        Ok(())
    }
}

/// Content-addressed reference to an opaque byte blob.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRef {
    /// Domain-separated BLAKE3-256 digest of the blob payload.
    pub hash: HashRef,
    /// Exact payload byte length.
    pub length: U64,
    /// Bounded ASCII media type (for example `application/octet-stream`).
    pub media_type: String,
}

impl Validate for ContentRef {
    fn validate(&self) -> Result<(), ContractError> {
        self.hash.validate()?;
        validate_media_type(&self.media_type)?;
        Ok(())
    }
}

/// Validates a domain separation label.
///
/// # Errors
///
/// Rejects empty labels, labels longer than [`MAX_DOMAIN_BYTES`], and labels
/// containing characters outside `[a-z0-9._-]`.
pub fn validate_domain(domain: &str) -> Result<(), ContractError> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return Err(invalid("domain", "expected 1..=128 ASCII bytes"));
    }
    let valid_first = domain
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let valid_chars = domain
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte));
    if !valid_first || !valid_chars {
        return Err(invalid(
            "domain",
            "expected lowercase ASCII domain matching [a-z0-9][a-z0-9._-]*",
        ));
    }
    Ok(())
}

/// Validates a bounded ASCII media-type label of the form `type/subtype`.
fn validate_media_type(media_type: &str) -> Result<(), ContractError> {
    if media_type.is_empty() || media_type.len() > MAX_MEDIA_TYPE_BYTES {
        return Err(invalid("media_type", "expected 1..=128 ASCII bytes"));
    }
    let Some((major, minor)) = media_type.split_once('/') else {
        return Err(invalid("media_type", "expected type/subtype"));
    };
    let is_token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
    };
    if !is_token(major) || !is_token(minor) {
        return Err(invalid("media_type", "invalid media type token"));
    }
    Ok(())
}

/// Validates that an [`IdSet`] is bounded and strictly ascending without
/// duplicates.
///
/// # Errors
///
/// Returns [`ContractError`] when the slice exceeds [`MAX_ARRAY_ELEMENTS`] or
/// contains unsorted or duplicate identifiers.
pub fn validate_ids(ids: &[Id], field: &'static str) -> Result<(), ContractError> {
    validate_sorted(ids, |id| id.as_str(), field)
}

/// Validates that a slice is bounded and strictly ascending under `key`.
///
/// # Errors
///
/// Returns [`ContractError`] when the slice exceeds [`MAX_ARRAY_ELEMENTS`] or
/// two adjacent keys are equal or out of order.
pub fn validate_sorted<T, K: Ord + ?Sized>(
    items: &[T],
    key: impl Fn(&T) -> &K,
    field: &'static str,
) -> Result<(), ContractError> {
    if items.len() > MAX_ARRAY_ELEMENTS {
        return Err(invalid(field, "exceeds maximum portable array length"));
    }
    for pair in items.windows(2) {
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(invalid(
                field,
                "must be strictly ascending without duplicates",
            ));
        }
    }
    Ok(())
}

fn is_canonical_unsigned_decimal(text: &str) -> bool {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    text == "0" || !text.starts_with('0')
}
