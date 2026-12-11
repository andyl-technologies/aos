//! Streaming canonical CBOR encoder.
//!
//! Writes the shortest valid CBOR head for every unsigned integer and length,
//! matching `Terrane.Cbor.encode` byte for byte.

use crate::decode::MAX_CBOR_DEPTH;
use crate::error::CborError;
use crate::value::CborValue;

/// Streaming encoder for Terrane's deterministic 5-type CBOR format.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    buffer: Vec<u8>,
}

impl Encoder {
    /// Creates an empty encoder.
    #[must_use]
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Creates an empty encoder with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
        }
    }

    /// Returns the bytes written so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buffer
    }

    /// Consumes the encoder and returns the encoded byte buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buffer
    }

    /// Writes a canonical CBOR head for `major` and `argument`.
    fn write_head(&mut self, major: u8, argument: u64) {
        let prefix = major << 5;

        if argument < 24 {
            self.buffer.push(prefix | (argument as u8));
        } else if argument <= u64::from(u8::MAX) {
            self.buffer.push(prefix | 24);
            self.buffer.push(argument as u8);
        } else if argument <= u64::from(u16::MAX) {
            self.buffer.push(prefix | 25);
            self.buffer
                .extend_from_slice(&(argument as u16).to_be_bytes());
        } else if argument <= u64::from(u32::MAX) {
            self.buffer.push(prefix | 26);
            self.buffer
                .extend_from_slice(&(argument as u32).to_be_bytes());
        } else {
            self.buffer.push(prefix | 27);
            self.buffer.extend_from_slice(&argument.to_be_bytes());
        }
    }

    /// Writes a major-type-0 unsigned integer.
    pub fn write_uint(&mut self, value: u64) {
        self.write_head(0, value);
    }

    /// Writes a major-type-2 byte string.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_head(2, bytes.len() as u64);
        self.buffer.extend_from_slice(bytes);
    }

    /// Writes a major-type-3 text string from bytes after validating RFC 8949 UTF-8.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::InvalidUtf8`] if `bytes` is not valid UTF-8.
    pub fn write_text_bytes(&mut self, bytes: &[u8]) -> Result<(), CborError> {
        if std::str::from_utf8(bytes).is_err() {
            return Err(CborError::InvalidUtf8);
        }
        self.write_head(3, bytes.len() as u64);
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes a major-type-3 UTF-8 text string.
    pub fn write_text(&mut self, text: &str) {
        let bytes = text.as_bytes();
        self.write_head(3, bytes.len() as u64);
        self.buffer.extend_from_slice(bytes);
    }

    /// Writes a major-type-4 array header for `len` items.
    pub fn write_array_header(&mut self, len: u64) {
        self.write_head(4, len);
    }

    /// Writes a major-type-5 map header for `len` entries.
    pub fn write_map_header(&mut self, len: u64) {
        self.write_head(5, len);
    }

    /// Encodes a complete [`CborValue`] iteratively.
    ///
    /// Transactional on error: if any nested map contains duplicate or
    /// non-ascending keys, any text string is invalid UTF-8, or nesting depth
    /// exceeds [`MAX_CBOR_DEPTH`], any bytes written during this call are rolled
    /// back so the encoder buffer remains unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::NonAscendingMapKey`] if any map in `value` has
    /// duplicate or unsorted keys, [`CborError::InvalidUtf8`] if any
    /// [`CborValue::Text`] payload is not valid UTF-8, or
    /// [`CborError::DepthLimitExceeded`] if `value` exceeds [`MAX_CBOR_DEPTH`].
    pub fn write_value(&mut self, value: &CborValue) -> Result<(), CborError> {
        enum Task<'a> {
            Value(&'a CborValue, usize),
            MapKey(u64),
        }

        let start_len = self.buffer.len();
        let mut tasks = vec![Task::Value(value, 1)];

        while let Some(task) = tasks.pop() {
            match task {
                Task::MapKey(key) => self.write_uint(key),
                Task::Value(current, level) => {
                    if level > MAX_CBOR_DEPTH {
                        self.buffer.truncate(start_len);
                        return Err(CborError::DepthLimitExceeded {
                            max_depth: MAX_CBOR_DEPTH,
                        });
                    }
                    match current {
                        CborValue::Uint(n) => self.write_uint(*n),
                        CborValue::Bytes(bytes) => self.write_bytes(bytes),
                        CborValue::Text(bytes) => {
                            if let Err(err) = self.write_text_bytes(bytes) {
                                self.buffer.truncate(start_len);
                                return Err(err);
                            }
                        }
                        CborValue::Array(items) => {
                            self.write_array_header(items.len() as u64);
                            for item in items.iter().rev() {
                                tasks.push(Task::Value(item, level + 1));
                            }
                        }
                        CborValue::Map(entries) => {
                            let mut previous: Option<u64> = None;
                            for (key, _) in entries {
                                if let Some(prev) = previous
                                    && *key <= prev
                                {
                                    self.buffer.truncate(start_len);
                                    return Err(CborError::NonAscendingMapKey {
                                        previous: prev,
                                        current: *key,
                                    });
                                }
                                previous = Some(*key);
                            }

                            self.write_map_header(entries.len() as u64);
                            for (key, entry_value) in entries.iter().rev() {
                                tasks.push(Task::Value(entry_value, level + 1));
                                tasks.push(Task::MapKey(*key));
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// Encodes a [`CborValue`] into its unique canonical CBOR byte representation.
///
/// # Errors
///
/// Returns [`CborError::NonAscendingMapKey`] if any map contains duplicate or
/// out-of-order keys, [`CborError::InvalidUtf8`] if any text string is not valid
/// UTF-8, or [`CborError::DepthLimitExceeded`] if nesting exceeds
/// [`MAX_CBOR_DEPTH`].
pub fn encode(value: &CborValue) -> Result<Vec<u8>, CborError> {
    let mut encoder = Encoder::new();
    encoder.write_value(value)?;
    Ok(encoder.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_value_rolls_back_buffer_on_nested_error() {
        let mut encoder = Encoder::new();
        encoder.write_uint(7);
        let before = encoder.as_bytes().to_vec();

        let bad_nested = CborValue::Array(vec![
            CborValue::Uint(1),
            CborValue::Map(vec![(2, CborValue::Uint(10)), (1, CborValue::Uint(20))]),
        ]);
        assert_eq!(
            encoder.write_value(&bad_nested),
            Err(CborError::NonAscendingMapKey {
                previous: 2,
                current: 1,
            })
        );
        assert_eq!(encoder.as_bytes(), before.as_slice());

        let bad_utf8 =
            CborValue::Array(vec![CborValue::Uint(1), CborValue::Text(vec![0xFF, 0xFE])]);
        assert_eq!(encoder.write_value(&bad_utf8), Err(CborError::InvalidUtf8));
        assert_eq!(encoder.as_bytes(), before.as_slice());

        let mut too_deep = CborValue::Uint(0);
        for _ in 0..MAX_CBOR_DEPTH {
            too_deep = CborValue::Array(vec![too_deep]);
        }
        assert_eq!(
            encoder.write_value(&too_deep),
            Err(CborError::DepthLimitExceeded {
                max_depth: MAX_CBOR_DEPTH,
            })
        );
        assert_eq!(encoder.as_bytes(), before.as_slice());
    }
}
