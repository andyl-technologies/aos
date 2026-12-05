//! Value representation for Terrane's 5-type deterministic CBOR subset.

use crate::error::CborError;

/// A value in Terrane's canonical 5-type CBOR encoding.
///
/// [`CborValue::Text`] retains raw bytes at the low-level CBOR layer, matching
/// `Terrane.Cbor.Value`, so encoding and decoding neither reject nor normalize
/// text payloads here. Higher-level protocol schemas validate UTF-8 using
/// [`CborValue::read_utf8_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    /// Major type 0: unsigned 64-bit integer.
    Uint(u64),
    /// Major type 2: byte string.
    Bytes(Vec<u8>),
    /// Major type 3: text string stored as raw bytes.
    Text(Vec<u8>),
    /// Major type 4: ordered sequence of values.
    Array(Vec<CborValue>),
    /// Major type 5: map from unsigned 64-bit integer keys to values, in strictly ascending key order.
    Map(Vec<(u64, CborValue)>),
}

impl CborValue {
    /// Constructs a [`CborValue::Text`] from a UTF-8 string slice.
    #[must_use]
    pub fn text_from_str(text: &str) -> Self {
        Self::Text(text.as_bytes().to_vec())
    }

    /// Returns whether this value is well-formed for canonical encoding.
    ///
    /// Every map at any depth must have strictly ascending unsigned integer
    /// keys. Uses an explicit heap stack so deeply nested values cannot
    /// overflow the call stack.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let mut stack = vec![self];

        while let Some(value) = stack.pop() {
            match value {
                Self::Uint(_) | Self::Bytes(_) | Self::Text(_) => {}
                Self::Array(items) => {
                    for item in items {
                        stack.push(item);
                    }
                }
                Self::Map(entries) => {
                    let mut previous: Option<u64> = None;
                    for (key, entry_value) in entries {
                        if let Some(prev) = previous
                            && *key <= prev
                        {
                            return false;
                        }
                        previous = Some(*key);
                        stack.push(entry_value);
                    }
                }
            }
        }

        true
    }

    /// Returns the integer if this value is [`CborValue::Uint`].
    #[must_use]
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the byte slice if this value is [`CborValue::Bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Returns the raw text bytes if this value is [`CborValue::Text`].
    #[must_use]
    pub fn as_text_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Text(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Interprets a [`CborValue::Text`] payload as validated UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::InvalidUtf8`] if `self` is not [`CborValue::Text`]
    /// or its payload is not valid UTF-8.
    pub fn read_utf8_text(&self) -> Result<&str, CborError> {
        match self {
            Self::Text(bytes) => std::str::from_utf8(bytes).map_err(|_| CborError::InvalidUtf8),
            _ => Err(CborError::InvalidUtf8),
        }
    }

    /// Returns the item slice if this value is [`CborValue::Array`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the entry slice if this value is [`CborValue::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&[(u64, CborValue)]> {
        match self {
            Self::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}
