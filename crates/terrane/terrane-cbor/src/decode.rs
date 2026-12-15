//! Hardened iterative canonical CBOR decoder.
//!
//! Uses an explicit heap frame stack with a configurable nesting depth limit,
//! validates remaining input bytes before allocating container storage, and
//! rejects every non-canonical encoding refused by `Terrane.Cbor.decode`.

use crate::error::CborError;
use crate::value::CborValue;

/// Maximum CBOR nesting depth accepted by [`decode`], matching
/// `Terrane.Cbor.maxCborDepth`.
///
/// Scalars (`Uint`, `Bytes`, `Text`) and empty containers (`Array([])`,
/// `Map([])`) have depth `1`; each enclosing non-empty `Array` or `Map` adds
/// `1`.
pub const MAX_CBOR_DEPTH: usize = 32;

/// Default maximum container nesting depth accepted by [`decode`].
pub const DEFAULT_MAX_DEPTH: usize = MAX_CBOR_DEPTH;

/// Maximum initial element capacity pre-allocated for a single container.
///
/// Containers grow naturally as real items are decoded, so untrusted headers
/// cannot trigger large speculative allocations even within a large input.
const MAX_INITIAL_CAPACITY: usize = 1024;

#[derive(Debug)]
struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn read_byte(&mut self) -> Result<u8, CborError> {
        let byte = *self
            .input
            .get(self.offset)
            .ok_or(CborError::UnexpectedEof)?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(CborError::UnexpectedEof)?;
        let slice = self
            .input
            .get(self.offset..end)
            .ok_or(CborError::UnexpectedEof)?;
        self.offset = end;
        Ok(slice)
    }

    fn read_head(&mut self) -> Result<(u8, u64), CborError> {
        let lead = self.read_byte()?;
        let major = lead >> 5;
        let info = lead & 0x1F;

        let argument = match info {
            0..=23 => u64::from(info),
            24 => {
                let value = u64::from(self.read_byte()?);
                if value < 24 {
                    return Err(CborError::NonCanonicalInteger { info, value });
                }
                value
            }
            25 => {
                let bytes = self.read_exact(2)?;
                let value = u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                if value < 256 {
                    return Err(CborError::NonCanonicalInteger { info, value });
                }
                value
            }
            26 => {
                let bytes = self.read_exact(4)?;
                let value = u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                if value < 65_536 {
                    return Err(CborError::NonCanonicalInteger { info, value });
                }
                value
            }
            27 => {
                let bytes = self.read_exact(8)?;
                let value = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                if value < 4_294_967_296 {
                    return Err(CborError::NonCanonicalInteger { info, value });
                }
                value
            }
            _ => return Err(CborError::InvalidAdditionalInfo { info }),
        };

        Ok((major, argument))
    }
}

enum Frame {
    Array {
        remaining: usize,
        items: Vec<CborValue>,
    },
    Map {
        remaining: usize,
        entries: Vec<(u64, CborValue)>,
        pending_key: Option<u64>,
        last_key: Option<u64>,
    },
}

/// Decodes one canonical CBOR value using [`DEFAULT_MAX_DEPTH`].
///
/// # Errors
///
/// Returns a [`CborError`] if the input is truncated, contains unsupported
/// major types or additional info, uses non-canonical integer heads, contains
/// non-uint or non-ascending map keys, exceeds [`DEFAULT_MAX_DEPTH`], or has
/// trailing bytes.
pub fn decode(input: &[u8]) -> Result<CborValue, CborError> {
    decode_with_max_depth(input, DEFAULT_MAX_DEPTH)
}

/// Decodes one canonical CBOR value with an explicit maximum nesting depth.
///
/// Depth follows `Terrane.Cbor.Value.depth`: scalars (`Uint`, `Bytes`, `Text`)
/// and empty containers have depth `1`, and each enclosing non-empty `Array` or
/// `Map` adds `1`. A `max_depth` of `0` rejects all inputs.
///
/// # Errors
///
/// Returns a [`CborError`] on any canonicality violation, invalid UTF-8 in a
/// text string, truncation, trailing byte, or nesting deeper than `max_depth`.
pub fn decode_with_max_depth(input: &[u8], max_depth: usize) -> Result<CborValue, CborError> {
    let mut cursor = Cursor::new(input);
    let root = decode_one_from_cursor(&mut cursor, max_depth)?;
    let trailing = cursor.remaining();
    if trailing != 0 {
        return Err(CborError::TrailingBytes {
            remaining: trailing,
        });
    }
    Ok(root)
}

#[derive(Debug, Clone, Copy)]
enum StreamFrame {
    Array {
        remaining: usize,
    },
    Map {
        remaining: usize,
        expecting_key: bool,
        last_key: Option<u64>,
    },
}

/// Zero-AST streaming canonical CBOR decoder borrowing byte and UTF-8 text
/// slices directly from the input buffer.
///
/// Enforces the exact same canonicality, shortest-head, strictly ascending
/// uint map key, RFC 8949 UTF-8, container bounds, and `max_depth` rules as
/// [`decode_with_max_depth`] without allocating intermediate [`CborValue`]
/// trees or heap frame stacks.
#[derive(Debug)]
pub struct Decoder<'a> {
    cursor: Cursor<'a>,
    max_depth: usize,
    depth: usize,
    root_done: bool,
    frames: [StreamFrame; MAX_CBOR_DEPTH],
}

impl<'a> Decoder<'a> {
    /// Creates a streaming decoder over `input` with [`MAX_CBOR_DEPTH`].
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        Self::with_max_depth(input, MAX_CBOR_DEPTH)
    }

    /// Creates a streaming decoder over `input` with an explicit maximum
    /// nesting depth (capped at [`MAX_CBOR_DEPTH`]).
    #[must_use]
    pub fn with_max_depth(input: &'a [u8], max_depth: usize) -> Self {
        Self {
            cursor: Cursor::new(input),
            max_depth: max_depth.min(MAX_CBOR_DEPTH),
            depth: 0,
            root_done: false,
            frames: [StreamFrame::Array { remaining: 0 }; MAX_CBOR_DEPTH],
        }
    }

    /// Returns the number of unread bytes remaining in the input slice.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.cursor.remaining()
    }

    /// Peeks the 3-bit major type of the next CBOR item without consuming it.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::UnexpectedEof`] if no bytes remain.
    pub fn peek_major(&self) -> Result<u8, CborError> {
        let lead = *self
            .cursor
            .input
            .get(self.cursor.offset)
            .ok_or(CborError::UnexpectedEof)?;
        Ok(lead >> 5)
    }

    fn prepare_value(&self) -> Result<(), CborError> {
        if self.max_depth == 0 || self.depth >= self.max_depth {
            return Err(CborError::DepthLimitExceeded {
                max_depth: self.max_depth,
            });
        }
        if self.depth == 0 && self.root_done {
            return Err(CborError::TrailingBytes {
                remaining: self.cursor.remaining(),
            });
        }
        if self.depth > 0
            && let StreamFrame::Map {
                expecting_key: true,
                ..
            } = self.frames[self.depth - 1]
        {
            return Err(CborError::UnexpectedEof);
        }
        Ok(())
    }

    fn complete_value(&mut self) {
        while self.depth > 0 {
            let top = &mut self.frames[self.depth - 1];
            match top {
                StreamFrame::Array { remaining } => {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.depth -= 1;
                    } else {
                        return;
                    }
                }
                StreamFrame::Map {
                    remaining,
                    expecting_key,
                    ..
                } => {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.depth -= 1;
                    } else {
                        *expecting_key = true;
                        return;
                    }
                }
            }
        }
        self.root_done = true;
    }

    fn check_major(expected: u8, actual: u8) -> Result<(), CborError> {
        if actual == expected {
            Ok(())
        } else if matches!(actual, 0 | 2 | 3 | 4 | 5) {
            Err(CborError::UnexpectedMajorType { expected, actual })
        } else {
            Err(CborError::UnsupportedMajorType { major: actual })
        }
    }

    /// Reads one canonical major-type-0 unsigned integer.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on EOF, non-canonical head, depth overflow, or
    /// mismatched/unsupported major type.
    pub fn read_uint(&mut self) -> Result<u64, CborError> {
        self.prepare_value()?;
        let (major, argument) = self.cursor.read_head()?;
        Self::check_major(0, major)?;
        self.complete_value();
        Ok(argument)
    }

    /// Reads one canonical major-type-2 byte string as a zero-copy borrowed slice.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on EOF, non-canonical head, length exceeding input,
    /// depth overflow, or mismatched/unsupported major type.
    pub fn read_bytes_borrowed(&mut self) -> Result<&'a [u8], CborError> {
        self.prepare_value()?;
        let (major, argument) = self.cursor.read_head()?;
        Self::check_major(2, major)?;
        let remaining = self.cursor.remaining();
        let len = usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
            declared: argument,
            remaining,
        })?;
        if len > remaining {
            return Err(CborError::LengthExceedsInput {
                declared: argument,
                remaining,
            });
        }
        let slice = self.cursor.read_exact(len)?;
        self.complete_value();
        Ok(slice)
    }

    /// Reads one canonical major-type-3 UTF-8 text string as a zero-copy borrowed `&str`.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::InvalidUtf8`] if the payload is not valid UTF-8, or
    /// another [`CborError`] on EOF, non-canonical head, bounds violation, or
    /// mismatched/unsupported major type.
    pub fn read_text_borrowed(&mut self) -> Result<&'a str, CborError> {
        self.prepare_value()?;
        let (major, argument) = self.cursor.read_head()?;
        Self::check_major(3, major)?;
        let remaining = self.cursor.remaining();
        let len = usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
            declared: argument,
            remaining,
        })?;
        if len > remaining {
            return Err(CborError::LengthExceedsInput {
                declared: argument,
                remaining,
            });
        }
        let slice = self.cursor.read_exact(len)?;
        let text = std::str::from_utf8(slice).map_err(|_| CborError::InvalidUtf8)?;
        self.complete_value();
        Ok(text)
    }

    /// Reads one canonical major-type-4 array header and returns its item count.
    ///
    /// Non-empty arrays push a frame onto the inline depth stack so callers
    /// must read exactly `count` items before finishing the enclosing container.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on EOF, non-canonical head, length exceeding input,
    /// depth limit violation, or mismatched/unsupported major type.
    pub fn read_array_len(&mut self) -> Result<usize, CborError> {
        self.prepare_value()?;
        let (major, argument) = self.cursor.read_head()?;
        Self::check_major(4, major)?;
        let remaining = self.cursor.remaining();
        let count = usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
            declared: argument,
            remaining,
        })?;
        if count == 0 {
            self.complete_value();
            return Ok(0);
        }
        if self.depth + 1 >= self.max_depth {
            return Err(CborError::DepthLimitExceeded {
                max_depth: self.max_depth,
            });
        }
        if count > remaining {
            return Err(CborError::LengthExceedsInput {
                declared: argument,
                remaining,
            });
        }
        self.frames[self.depth] = StreamFrame::Array { remaining: count };
        self.depth += 1;
        Ok(count)
    }

    /// Reads one canonical major-type-5 map header and returns its entry count.
    ///
    /// Non-empty maps push a frame onto the inline depth stack; callers must
    /// alternate [`Self::read_map_key`] and one value read for each of the
    /// `count` entries.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on EOF, non-canonical head, length exceeding input,
    /// depth limit violation, or mismatched/unsupported major type.
    pub fn read_map_len(&mut self) -> Result<usize, CborError> {
        self.prepare_value()?;
        let (major, argument) = self.cursor.read_head()?;
        Self::check_major(5, major)?;
        let remaining = self.cursor.remaining();
        let count = usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
            declared: argument,
            remaining,
        })?;
        if count == 0 {
            self.complete_value();
            return Ok(0);
        }
        if self.depth + 1 >= self.max_depth {
            return Err(CborError::DepthLimitExceeded {
                max_depth: self.max_depth,
            });
        }
        if count > remaining / 2 {
            return Err(CborError::LengthExceedsInput {
                declared: argument,
                remaining,
            });
        }
        self.frames[self.depth] = StreamFrame::Map {
            remaining: count,
            expecting_key: true,
            last_key: None,
        };
        self.depth += 1;
        Ok(count)
    }

    /// Reads the next strictly ascending uint key inside the active map frame.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::NonUintMapKey`] if the key is not major type 0,
    /// [`CborError::NonAscendingMapKey`] if the key is not strictly greater
    /// than the preceding key, or [`CborError::UnexpectedEof`] if not inside a
    /// map awaiting a key.
    pub fn read_map_key(&mut self) -> Result<u64, CborError> {
        if self.depth == 0 {
            return Err(CborError::UnexpectedEof);
        }
        let StreamFrame::Map {
            expecting_key,
            last_key,
            ..
        } = &mut self.frames[self.depth - 1]
        else {
            return Err(CborError::UnexpectedEof);
        };
        if !*expecting_key {
            return Err(CborError::UnexpectedEof);
        }
        let (major, key) = self.cursor.read_head()?;
        if major != 0 {
            return Err(CborError::NonUintMapKey { major });
        }
        if let Some(prev) = *last_key
            && key <= prev
        {
            return Err(CborError::NonAscendingMapKey {
                previous: prev,
                current: key,
            });
        }
        *last_key = Some(key);
        *expecting_key = false;
        Ok(key)
    }

    /// Decodes one complete nested [`CborValue`] at the current stream position
    /// while respecting the remaining nesting depth budget.
    ///
    /// # Errors
    ///
    /// Returns [`CborError`] on any canonicality, UTF-8, bounds, or depth error.
    pub fn read_value(&mut self) -> Result<CborValue, CborError> {
        self.prepare_value()?;
        let sub_max = self.max_depth - self.depth;
        let value = decode_one_from_cursor(&mut self.cursor, sub_max)?;
        self.complete_value();
        Ok(value)
    }

    /// Verifies that the root item and all nested containers have completed and
    /// zero trailing bytes remain.
    ///
    /// # Errors
    ///
    /// Returns [`CborError::UnexpectedEof`] if the root item or any open
    /// container was not fully read, or [`CborError::TrailingBytes`] if
    /// unconsumed bytes remain.
    pub fn finish(self) -> Result<(), CborError> {
        if !self.root_done || self.depth != 0 {
            return Err(CborError::UnexpectedEof);
        }
        let trailing = self.cursor.remaining();
        if trailing != 0 {
            return Err(CborError::TrailingBytes {
                remaining: trailing,
            });
        }
        Ok(())
    }
}

fn decode_one_from_cursor(
    cursor: &mut Cursor<'_>,
    max_depth: usize,
) -> Result<CborValue, CborError> {
    if max_depth == 0 {
        return Err(CborError::DepthLimitExceeded { max_depth });
    }
    let mut frames: Vec<Frame> = Vec::new();
    'outer: loop {
        if frames.len() >= max_depth {
            return Err(CborError::DepthLimitExceeded { max_depth });
        }
        if let Some(Frame::Map {
            pending_key,
            last_key,
            ..
        }) = frames.last_mut()
            && pending_key.is_none()
        {
            let (major, key) = cursor.read_head()?;
            if major != 0 {
                return Err(CborError::NonUintMapKey { major });
            }
            if let Some(prev) = *last_key
                && key <= prev
            {
                return Err(CborError::NonAscendingMapKey {
                    previous: prev,
                    current: key,
                });
            }
            *last_key = Some(key);
            *pending_key = Some(key);
        }

        let (major, argument) = cursor.read_head()?;
        let completed = match major {
            0 => Some(CborValue::Uint(argument)),
            2 | 3 => {
                let remaining = cursor.remaining();
                let len = usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
                    declared: argument,
                    remaining,
                })?;
                if len > remaining {
                    return Err(CborError::LengthExceedsInput {
                        declared: argument,
                        remaining,
                    });
                }
                let slice = cursor.read_exact(len)?;
                if major == 2 {
                    Some(CborValue::Bytes(slice.to_vec()))
                } else {
                    if std::str::from_utf8(slice).is_err() {
                        return Err(CborError::InvalidUtf8);
                    }
                    Some(CborValue::Text(slice.to_vec()))
                }
            }
            4 => {
                let remaining = cursor.remaining();
                let count =
                    usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
                        declared: argument,
                        remaining,
                    })?;
                if count == 0 {
                    Some(CborValue::Array(Vec::new()))
                } else {
                    if frames.len() + 1 >= max_depth {
                        return Err(CborError::DepthLimitExceeded { max_depth });
                    }
                    if count > remaining {
                        return Err(CborError::LengthExceedsInput {
                            declared: argument,
                            remaining,
                        });
                    }
                    frames.push(Frame::Array {
                        remaining: count,
                        items: Vec::with_capacity(count.min(MAX_INITIAL_CAPACITY)),
                    });
                    None
                }
            }
            5 => {
                let remaining = cursor.remaining();
                let count =
                    usize::try_from(argument).map_err(|_| CborError::LengthExceedsInput {
                        declared: argument,
                        remaining,
                    })?;
                if count == 0 {
                    Some(CborValue::Map(Vec::new()))
                } else {
                    if frames.len() + 1 >= max_depth {
                        return Err(CborError::DepthLimitExceeded { max_depth });
                    }
                    if count > remaining / 2 {
                        return Err(CborError::LengthExceedsInput {
                            declared: argument,
                            remaining,
                        });
                    }
                    frames.push(Frame::Map {
                        remaining: count,
                        entries: Vec::with_capacity(count.min(MAX_INITIAL_CAPACITY)),
                        pending_key: None,
                        last_key: None,
                    });
                    None
                }
            }
            _ => return Err(CborError::UnsupportedMajorType { major }),
        };

        let Some(mut value) = completed else {
            continue;
        };

        loop {
            let Some(frame) = frames.pop() else {
                break 'outer Ok(value);
            };
            match frame {
                Frame::Array {
                    mut remaining,
                    mut items,
                } => {
                    items.push(value);
                    remaining -= 1;
                    if remaining == 0 {
                        value = CborValue::Array(items);
                    } else {
                        frames.push(Frame::Array { remaining, items });
                        break;
                    }
                }
                Frame::Map {
                    mut remaining,
                    mut entries,
                    mut pending_key,
                    last_key,
                } => {
                    let key = pending_key.take().ok_or(CborError::UnexpectedEof)?;
                    entries.push((key, value));
                    remaining -= 1;
                    if remaining == 0 {
                        value = CborValue::Map(entries);
                    } else {
                        frames.push(Frame::Map {
                            remaining,
                            entries,
                            pending_key,
                            last_key,
                        });
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{Encoder, encode};

    #[test]
    fn round_trip_boundaries() {
        let value = CborValue::Array(vec![
            CborValue::Uint(0),
            CborValue::Uint(23),
            CborValue::Uint(24),
            CborValue::Uint(255),
            CborValue::Uint(256),
            CborValue::Uint(65_535),
            CborValue::Uint(65_536),
            CborValue::Uint(4_294_967_295),
            CborValue::Uint(4_294_967_296),
            CborValue::Uint(u64::MAX),
            CborValue::Bytes(vec![0xDE, 0xAD]),
            CborValue::text_from_str("terrane"),
            CborValue::Map(vec![
                (0, CborValue::Array(vec![])),
                (24, CborValue::Map(vec![])),
            ]),
        ]);

        let Ok(encoded) = encode(&value) else {
            panic!("well-formed value encodes");
        };
        let Ok(decoded) = decode(&encoded) else {
            panic!("canonical bytes decode");
        };
        assert_eq!(decoded, value);
    }

    #[test]
    fn rejects_depth_limit() {
        // 31 nested arrays containing uint 0 has Value.depth == 32 == MAX_CBOR_DEPTH.
        let mut at_limit = vec![0x81; MAX_CBOR_DEPTH - 1];
        at_limit.push(0x00);

        let Ok(decoded) = decode(&at_limit) else {
            panic!("depth 32 must decode");
        };
        assert_eq!(decoded.depth(), MAX_CBOR_DEPTH);
        assert!(decoded.is_well_formed());
        assert_eq!(encode(&decoded), Ok(at_limit.clone()));

        assert_eq!(
            decode_with_max_depth(&at_limit, MAX_CBOR_DEPTH - 1),
            Err(CborError::DepthLimitExceeded {
                max_depth: MAX_CBOR_DEPTH - 1
            })
        );

        // 32 nested arrays containing uint 0 has Value.depth == 33 > MAX_CBOR_DEPTH.
        let mut too_deep = vec![0x81; MAX_CBOR_DEPTH];
        too_deep.push(0x00);
        assert_eq!(
            decode(&too_deep),
            Err(CborError::DepthLimitExceeded {
                max_depth: MAX_CBOR_DEPTH
            })
        );

        // Empty array nested 31 times has depth 32; 32 times has depth 33.
        let mut empty_at_limit = vec![0x81; MAX_CBOR_DEPTH - 1];
        empty_at_limit.push(0x80);
        let Ok(empty_decoded) = decode(&empty_at_limit) else {
            panic!("empty array at depth 32 must decode");
        };
        assert_eq!(empty_decoded.depth(), MAX_CBOR_DEPTH);

        let mut empty_too_deep = vec![0x81; MAX_CBOR_DEPTH];
        empty_too_deep.push(0x80);
        assert_eq!(
            decode(&empty_too_deep),
            Err(CborError::DepthLimitExceeded {
                max_depth: MAX_CBOR_DEPTH
            })
        );

        // max_depth 0 rejects even scalars.
        assert_eq!(
            decode_with_max_depth(&[0x00], 0),
            Err(CborError::DepthLimitExceeded { max_depth: 0 })
        );
    }

    #[test]
    fn rejects_invalid_utf8_text() {
        // Major 3, length 2, bytes 0xFF 0xFE.
        assert_eq!(decode(&[0x62, 0xFF, 0xFE]), Err(CborError::InvalidUtf8));

        let invalid = CborValue::Text(vec![0xFF, 0xFE]);
        assert!(!invalid.is_well_formed());
        assert_eq!(encode(&invalid), Err(CborError::InvalidUtf8));
    }

    #[test]
    fn rejects_oversized_length_headers_without_oom() {
        // Byte string declaring u64::MAX bytes.
        let huge_bytes = [0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            decode(&huge_bytes),
            Err(CborError::LengthExceedsInput { .. })
        ));

        // Array declaring u64::MAX items.
        let huge_array = [0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            decode(&huge_array),
            Err(CborError::LengthExceedsInput { .. })
        ));

        // Map declaring 2 items with only 3 bytes remaining.
        let short_map = [0xA2, 0x00, 0x00, 0x01];
        assert!(matches!(
            decode(&short_map),
            Err(CborError::LengthExceedsInput { .. })
        ));
    }

    #[test]
    fn rejects_unsupported_major_types_and_non_canonical_heads() {
        // Negative integer -1 (major 1).
        assert_eq!(
            decode(&[0x20]),
            Err(CborError::UnsupportedMajorType { major: 1 })
        );
        // Tag 0 (major 6).
        assert_eq!(
            decode(&[0xC0, 0x00]),
            Err(CborError::UnsupportedMajorType { major: 6 })
        );
        // Simple value false (major 7).
        assert_eq!(
            decode(&[0xF4]),
            Err(CborError::UnsupportedMajorType { major: 7 })
        );
        // Non-minimal 1-byte uint 23.
        assert_eq!(
            decode(&[0x18, 23]),
            Err(CborError::NonCanonicalInteger {
                info: 24,
                value: 23
            })
        );
        // Non-minimal 2-byte uint 255.
        assert_eq!(
            decode(&[0x19, 0x00, 0xFF]),
            Err(CborError::NonCanonicalInteger {
                info: 25,
                value: 255
            })
        );
        // Non-minimal 4-byte uint 65535.
        assert_eq!(
            decode(&[0x1A, 0x00, 0x00, 0xFF, 0xFF]),
            Err(CborError::NonCanonicalInteger {
                info: 26,
                value: 65_535
            })
        );
        // Non-minimal 8-byte uint 4294967295.
        assert_eq!(
            decode(&[0x1B, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]),
            Err(CborError::NonCanonicalInteger {
                info: 27,
                value: 4_294_967_295
            })
        );
    }

    #[test]
    fn read_utf8_text_checks_utf8() {
        let valid = CborValue::text_from_str("terrane");
        assert_eq!(valid.read_utf8_text(), Ok("terrane"));

        let invalid = CborValue::Text(vec![0xFF, 0xFE]);
        assert_eq!(invalid.read_utf8_text(), Err(CborError::InvalidUtf8));

        let bytes = CborValue::Bytes(b"terrane".to_vec());
        assert_eq!(bytes.read_utf8_text(), Err(CborError::InvalidUtf8));
    }

    #[test]
    fn streaming_encoder_matches_value_encoder() {
        let mut enc = Encoder::new();
        enc.write_map_header(2);
        enc.write_uint(0);
        enc.write_text("hi");
        enc.write_uint(1);
        enc.write_bytes(&[1, 2, 3]);

        let Ok(expected) = encode(&CborValue::Map(vec![
            (0, CborValue::text_from_str("hi")),
            (1, CborValue::Bytes(vec![1, 2, 3])),
        ])) else {
            panic!("encodes");
        };
        assert_eq!(enc.into_bytes(), expected);
    }

    #[test]
    fn streaming_decoder_matches_canonical_rules() {
        let mut enc = Encoder::new();
        enc.write_array_header(3);
        enc.write_uint(42);
        enc.write_bytes(&[0xDE, 0xAD]);
        enc.write_map_header(2);
        enc.write_uint(0);
        enc.write_text("ok");
        enc.write_uint(5);
        enc.write_array_header(0);
        let wire = enc.into_bytes();

        let mut dec = Decoder::new(&wire);
        assert_eq!(dec.read_array_len(), Ok(3));
        assert_eq!(dec.read_uint(), Ok(42));
        assert_eq!(dec.read_bytes_borrowed(), Ok([0xDE, 0xAD].as_slice()));
        assert_eq!(dec.read_map_len(), Ok(2));
        assert_eq!(dec.read_map_key(), Ok(0));
        assert_eq!(dec.read_text_borrowed(), Ok("ok"));
        assert_eq!(dec.read_map_key(), Ok(5));
        assert_eq!(dec.read_array_len(), Ok(0));
        assert_eq!(dec.finish(), Ok(()));

        // Rejects non-ascending map key and invalid UTF-8 and depth limit.
        let mut bad_map = Decoder::new(&[0xA2, 0x02, 0x00, 0x01, 0x00]);
        assert_eq!(bad_map.read_map_len(), Ok(2));
        assert_eq!(bad_map.read_map_key(), Ok(2));
        assert_eq!(bad_map.read_uint(), Ok(0));
        assert_eq!(
            bad_map.read_map_key(),
            Err(CborError::NonAscendingMapKey {
                previous: 2,
                current: 1,
            })
        );

        let mut bad_utf8 = Decoder::new(&[0x62, 0xFF, 0xFE]);
        assert_eq!(bad_utf8.read_text_borrowed(), Err(CborError::InvalidUtf8));

        let mut too_deep_bytes = vec![0x81; MAX_CBOR_DEPTH];
        too_deep_bytes.push(0x00);
        let mut too_deep = Decoder::new(&too_deep_bytes);
        for _ in 0..(MAX_CBOR_DEPTH - 1) {
            assert_eq!(too_deep.read_array_len(), Ok(1));
        }
        assert_eq!(
            too_deep.read_array_len(),
            Err(CborError::DepthLimitExceeded {
                max_depth: MAX_CBOR_DEPTH,
            })
        );
    }
}
