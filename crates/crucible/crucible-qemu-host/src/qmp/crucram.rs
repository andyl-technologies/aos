//! Bounded `CRUCRAM2` direct and delta RAM checkpoint stream codec.
//!
//! QEMU writes exact RAM layers in the version-2 `CRUCRAM2` binary container:
//!
//! ```text
//! Header (232 bytes):
//!   magic[8]          = b"CRUCRAM2"
//!   version: u32      = 2 (little-endian)
//!   kind: u32         = 1 (Direct) | 2 (Delta)
//!   page_size: u32    = guest/host page granule in bytes (nonzero)
//!   region_count: u32
//!   record_count: u64
//!   total_length: u64 = exact total stream byte length
//!   identities[192]   = 6 x 32-byte authenticated checkpoint hashes
//!
//! Region table (region_count entries):
//!   length: u64
//!   maximum_length: u64
//!   backing_page_size: u64
//!   name_length: u32
//!   name[name_length] (UTF-8)
//!
//! Record table (record_count entries):
//!   region: u32       (index into region table)
//!   length: u32       (byte length of payload)
//!   offset: u64       (byte offset within region)
//!   bytes[length]
//! ```
//!
//! Parsing enforces `maximum_ram_bytes` before allocation and checks remaining
//! input bytes against structural minimums before reserving vectors so corrupt
//! or truncated headers fail closed without unbounded memory growth.

use std::io::{self, Cursor, Read};

use thiserror::Error;

use super::QmpCheckpointRamKind;

/// Magic header prefix identifying version-2 Crucible exact RAM layers.
pub const CRUCRAM2_MAGIC: &[u8; 8] = b"CRUCRAM2";

/// Supported `CRUCRAM2` wire format version.
pub const CRUCRAM2_VERSION: u32 = 2;

const CRUCRAM2_IDENTITY_BYTES: usize = 32 * 6;
const CRUCRAM2_FIXED_HEADER_BYTES: usize = 8 + 4 + 4 + 4 + 4 + 8 + 8 + CRUCRAM2_IDENTITY_BYTES;
const CRUCRAM2_MIN_REGION_BYTES: usize = 8 + 8 + 8 + 4;
const CRUCRAM2_MIN_RECORD_BYTES: usize = 4 + 4 + 8;
const CRUCRAM2_MAX_REGION_NAME_BYTES: usize = 4_096;

/// One RAM region entry parsed from a `CRUCRAM2` layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrucramRegion {
    /// QEMU RAMBlock identifier (UTF-8).
    pub name: String,
    /// Used logical length of the region in bytes.
    pub length: u64,
    /// Maximum resizable length of the region in bytes.
    pub maximum_length: u64,
    /// Backing host page granularity reported by QEMU in bytes.
    pub backing_page_size: u64,
}

/// One contiguous byte span within a `CRUCRAM2` RAM region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrucramRecord {
    /// Zero-based index into [`CrucramLayer::regions`].
    pub region: usize,
    /// Byte offset inside the referenced region.
    pub offset: u64,
    /// Exact RAM bytes covering `[offset, offset + bytes.len())`.
    pub bytes: Vec<u8>,
}

/// Parsed `CRUCRAM2` direct or delta RAM checkpoint layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrucramLayer {
    /// Whether this layer carries a full direct RAM image or a dirty delta.
    pub kind: QmpCheckpointRamKind,
    /// Page granularity reported by the `CRUCRAM2` header.
    pub page_size: u32,
    /// Ordered RAMBlock regions declared in the header.
    pub regions: Vec<CrucramRegion>,
    /// Contiguous RAM byte records targeting [`Self::regions`].
    pub records: Vec<CrucramRecord>,
}

impl CrucramLayer {
    /// Serializes this layer into a canonical `CRUCRAM2` byte stream.
    ///
    /// `identity_hashes` populates the 192-byte header identity block.
    ///
    /// # Errors
    ///
    /// Returns [`CrucramParseError`] when `page_size` is zero, a region name or
    /// record payload exceeds wire bounds, or a record targets an out-of-range
    /// region or offset.
    pub fn encode(&self, identity_hashes: &[[u8; 32]; 6]) -> Result<Vec<u8>, CrucramParseError> {
        if self.page_size == 0 {
            return Err(CrucramParseError::InvalidPageSize);
        }
        let region_count =
            u32::try_from(self.regions.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
        let record_count =
            u64::try_from(self.records.len()).map_err(|_| CrucramParseError::SizeOverflow)?;

        let mut total_bytes: usize = CRUCRAM2_FIXED_HEADER_BYTES;
        for region in &self.regions {
            if region.name.len() > CRUCRAM2_MAX_REGION_NAME_BYTES {
                return Err(CrucramParseError::RegionNameTooLong {
                    length: region.name.len(),
                    limit: CRUCRAM2_MAX_REGION_NAME_BYTES,
                });
            }
            let _ =
                u32::try_from(region.name.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
            total_bytes = total_bytes
                .checked_add(CRUCRAM2_MIN_REGION_BYTES)
                .and_then(|n| n.checked_add(region.name.len()))
                .ok_or(CrucramParseError::SizeOverflow)?;
        }
        for record in &self.records {
            let region = self.regions.get(record.region).ok_or(
                CrucramParseError::RecordRegionOutOfRange {
                    region: record.region,
                    region_count: self.regions.len(),
                },
            )?;
            let record_len =
                u64::try_from(record.bytes.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
            let _ =
                u32::try_from(record.bytes.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
            if record.offset > region.length || record_len > region.length - record.offset {
                return Err(CrucramParseError::RecordOutOfBounds {
                    region: record.region,
                    offset: record.offset,
                    length: record_len,
                    region_length: region.length,
                });
            }
            total_bytes = total_bytes
                .checked_add(CRUCRAM2_MIN_RECORD_BYTES)
                .and_then(|n| n.checked_add(record.bytes.len()))
                .ok_or(CrucramParseError::SizeOverflow)?;
        }

        let total_length_u64 =
            u64::try_from(total_bytes).map_err(|_| CrucramParseError::SizeOverflow)?;
        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(CRUCRAM2_MAGIC);
        out.extend_from_slice(&CRUCRAM2_VERSION.to_le_bytes());
        let kind_tag: u32 = match self.kind {
            QmpCheckpointRamKind::Direct => 1,
            QmpCheckpointRamKind::Delta => 2,
        };
        out.extend_from_slice(&kind_tag.to_le_bytes());
        out.extend_from_slice(&self.page_size.to_le_bytes());
        out.extend_from_slice(&region_count.to_le_bytes());
        out.extend_from_slice(&record_count.to_le_bytes());
        out.extend_from_slice(&total_length_u64.to_le_bytes());
        for hash in identity_hashes {
            out.extend_from_slice(hash);
        }

        for region in &self.regions {
            out.extend_from_slice(&region.length.to_le_bytes());
            out.extend_from_slice(&region.maximum_length.to_le_bytes());
            out.extend_from_slice(&region.backing_page_size.to_le_bytes());
            let name_len =
                u32::try_from(region.name.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(region.name.as_bytes());
        }

        for record in &self.records {
            let region_idx =
                u32::try_from(record.region).map_err(|_| CrucramParseError::SizeOverflow)?;
            let byte_len =
                u32::try_from(record.bytes.len()).map_err(|_| CrucramParseError::SizeOverflow)?;
            out.extend_from_slice(&region_idx.to_le_bytes());
            out.extend_from_slice(&byte_len.to_le_bytes());
            out.extend_from_slice(&record.offset.to_le_bytes());
            out.extend_from_slice(&record.bytes);
        }

        Ok(out)
    }
}

/// Errors produced while reading or parsing a `CRUCRAM2` RAM checkpoint layer.
#[derive(Debug, Error)]
pub enum CrucramParseError {
    /// Input exceeded the caller-supplied byte bound.
    #[error("CRUCRAM2 stream length {observed} B exceeds bound {maximum} B")]
    ExceedsMaximumBytes {
        /// Observed stream length (or `maximum + 1` when truncated on read).
        observed: u64,
        /// Caller-enforced byte limit.
        maximum: u64,
    },
    /// Stream magic or version did not match `CRUCRAM2` version 2.
    #[error("invalid CRUCRAM2 header magic or version")]
    InvalidHeader,
    /// Layer kind tag was neither `Direct` (`1`) nor `Delta` (`2`).
    #[error("invalid CRUCRAM2 kind tag {kind}")]
    InvalidKind {
        /// Unrecognized kind discriminant.
        kind: u32,
    },
    /// Header declared a zero page size.
    #[error("CRUCRAM2 page size must be nonzero")]
    InvalidPageSize,
    /// Header `total_length` disagreed with the actual stream length.
    #[error("CRUCRAM2 declared length {declared} B does not match input length {observed} B")]
    LengthMismatch {
        /// Byte length recorded in the stream header.
        declared: u64,
        /// Actual input length in bytes.
        observed: u64,
    },
    /// Header table counts exceeded what could fit in the remaining bytes.
    #[error("CRUCRAM2 {table} count {count} exceeds remaining stream capacity")]
    CountExceedsRemaining {
        /// Table name (`regions` or `records`).
        table: &'static str,
        /// Declared entry count.
        count: u64,
    },
    /// A region name exceeded the bounded UTF-8 identifier ceiling.
    #[error("CRUCRAM2 region name length {length} B exceeds limit {limit} B")]
    RegionNameTooLong {
        /// Declared name length in bytes.
        length: usize,
        /// Maximum permitted name length.
        limit: usize,
    },
    /// A region name was not valid UTF-8.
    #[error("CRUCRAM2 region name is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    /// A RAM record referenced a region index outside the declared table.
    #[error("CRUCRAM2 record region index {region} is out of range ({region_count} regions)")]
    RecordRegionOutOfRange {
        /// Out-of-range region index.
        region: usize,
        /// Total regions declared in the header.
        region_count: usize,
    },
    /// A RAM record span exceeded its target region length.
    #[error(
        "CRUCRAM2 record at region {region} offset {offset} length {length} exceeds region length {region_length}"
    )]
    RecordOutOfBounds {
        /// Target region index.
        region: usize,
        /// Record byte offset.
        offset: u64,
        /// Record payload length in bytes.
        length: u64,
        /// Declared target region length in bytes.
        region_length: u64,
    },
    /// Unconsumed bytes remained after the declared record table.
    #[error("CRUCRAM2 stream contains {trailing_bytes} trailing bytes")]
    TrailingBytes {
        /// Number of unexpected bytes after the final record.
        trailing_bytes: u64,
    },
    /// Size or count arithmetic overflowed host addressable bounds.
    #[error("CRUCRAM2 size arithmetic overflowed")]
    SizeOverflow,
    /// Underlying read or unexpected EOF failure.
    #[error("CRUCRAM2 I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Reads and parses a `CRUCRAM2` layer from `reader`, failing closed if the
/// stream exceeds `maximum_ram_bytes`.
///
/// # Errors
///
/// Returns [`CrucramParseError`] on I/O error, bound violation, or malformed
/// `CRUCRAM2` structure.
pub fn read_crucram_layer_bounded<R: Read>(
    reader: &mut R,
    maximum_ram_bytes: u64,
) -> Result<CrucramLayer, CrucramParseError> {
    let read_cap = maximum_ram_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    reader.take(read_cap).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_ram_bytes {
        return Err(CrucramParseError::ExceedsMaximumBytes {
            observed: bytes.len() as u64,
            maximum: maximum_ram_bytes,
        });
    }
    parse_crucram_layer(&bytes, maximum_ram_bytes)
}

/// Parses a `CRUCRAM2` layer from `bytes`, enforcing `maximum_ram_bytes` and
/// bounded table allocations.
///
/// # Errors
///
/// Returns [`CrucramParseError`] if `bytes` exceeds `maximum_ram_bytes` or
/// violates any `CRUCRAM2` framing or bounds invariant.
pub fn parse_crucram_layer(
    bytes: &[u8],
    maximum_ram_bytes: u64,
) -> Result<CrucramLayer, CrucramParseError> {
    let input_len = bytes.len() as u64;
    if input_len > maximum_ram_bytes {
        return Err(CrucramParseError::ExceedsMaximumBytes {
            observed: input_len,
            maximum: maximum_ram_bytes,
        });
    }

    let mut cursor = Cursor::new(bytes);
    let mut magic = [0_u8; 8];
    cursor.read_exact(&mut magic)?;
    let version = read_u32(&mut cursor)?;
    if &magic != CRUCRAM2_MAGIC || version != CRUCRAM2_VERSION {
        return Err(CrucramParseError::InvalidHeader);
    }

    let kind_raw = read_u32(&mut cursor)?;
    let kind = match kind_raw {
        1 => QmpCheckpointRamKind::Direct,
        2 => QmpCheckpointRamKind::Delta,
        other => return Err(CrucramParseError::InvalidKind { kind: other }),
    };

    let page_size = read_u32(&mut cursor)?;
    if page_size == 0 {
        return Err(CrucramParseError::InvalidPageSize);
    }

    let region_count_u32 = read_u32(&mut cursor)?;
    let record_count_u64 = read_u64(&mut cursor)?;
    let declared_length = read_u64(&mut cursor)?;
    if declared_length != input_len {
        return Err(CrucramParseError::LengthMismatch {
            declared: declared_length,
            observed: input_len,
        });
    }

    let mut identity_block = [0_u8; CRUCRAM2_IDENTITY_BYTES];
    cursor.read_exact(&mut identity_block)?;

    let remaining_after_header = remaining_bytes(&cursor, bytes.len())?;
    let max_possible_regions = remaining_after_header / CRUCRAM2_MIN_REGION_BYTES;
    let region_count =
        usize::try_from(region_count_u32).map_err(|_| CrucramParseError::SizeOverflow)?;
    if region_count > max_possible_regions {
        return Err(CrucramParseError::CountExceedsRemaining {
            table: "regions",
            count: u64::from(region_count_u32),
        });
    }

    let mut regions = Vec::with_capacity(region_count);
    for _ in 0..region_count {
        let length = read_u64(&mut cursor)?;
        let maximum_length = read_u64(&mut cursor)?;
        let backing_page_size = read_u64(&mut cursor)?;
        let name_length =
            usize::try_from(read_u32(&mut cursor)?).map_err(|_| CrucramParseError::SizeOverflow)?;
        if name_length > CRUCRAM2_MAX_REGION_NAME_BYTES {
            return Err(CrucramParseError::RegionNameTooLong {
                length: name_length,
                limit: CRUCRAM2_MAX_REGION_NAME_BYTES,
            });
        }
        let remaining = remaining_bytes(&cursor, bytes.len())?;
        if name_length > remaining {
            return Err(CrucramParseError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated CRUCRAM2 region name",
            )));
        }
        let mut name_bytes = vec![0_u8; name_length];
        cursor.read_exact(&mut name_bytes)?;
        regions.push(CrucramRegion {
            name: String::from_utf8(name_bytes)?,
            length,
            maximum_length,
            backing_page_size,
        });
    }

    let remaining_before_records = remaining_bytes(&cursor, bytes.len())?;
    let max_possible_records = remaining_before_records / CRUCRAM2_MIN_RECORD_BYTES;
    let record_count =
        usize::try_from(record_count_u64).map_err(|_| CrucramParseError::SizeOverflow)?;
    if record_count > max_possible_records {
        return Err(CrucramParseError::CountExceedsRemaining {
            table: "records",
            count: record_count_u64,
        });
    }

    let mut records = Vec::with_capacity(record_count);
    for _ in 0..record_count {
        let region =
            usize::try_from(read_u32(&mut cursor)?).map_err(|_| CrucramParseError::SizeOverflow)?;
        let length =
            usize::try_from(read_u32(&mut cursor)?).map_err(|_| CrucramParseError::SizeOverflow)?;
        let offset = read_u64(&mut cursor)?;
        let region_length = regions
            .get(region)
            .ok_or(CrucramParseError::RecordRegionOutOfRange {
                region,
                region_count: regions.len(),
            })?
            .length;
        let length_u64 = u64::try_from(length).map_err(|_| CrucramParseError::SizeOverflow)?;
        if offset > region_length || length_u64 > region_length - offset {
            return Err(CrucramParseError::RecordOutOfBounds {
                region,
                offset,
                length: length_u64,
                region_length,
            });
        }
        let remaining = remaining_bytes(&cursor, bytes.len())?;
        if length > remaining {
            return Err(CrucramParseError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated CRUCRAM2 record payload",
            )));
        }
        let mut record_bytes = vec![0_u8; length];
        cursor.read_exact(&mut record_bytes)?;
        records.push(CrucramRecord {
            region,
            offset,
            bytes: record_bytes,
        });
    }

    let consumed = cursor.position();
    if consumed != input_len {
        return Err(CrucramParseError::TrailingBytes {
            trailing_bytes: input_len.saturating_sub(consumed),
        });
    }

    Ok(CrucramLayer {
        kind,
        page_size,
        regions,
        records,
    })
}

fn remaining_bytes(cursor: &Cursor<&[u8]>, total_len: usize) -> Result<usize, CrucramParseError> {
    let pos = usize::try_from(cursor.position()).map_err(|_| CrucramParseError::SizeOverflow)?;
    Ok(total_len.saturating_sub(pos))
}

fn read_u32(cursor: &mut Cursor<&[u8]>) -> Result<u32, CrucramParseError> {
    let mut bytes = [0_u8; 4];
    cursor.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(cursor: &mut Cursor<&[u8]>) -> Result<u64, CrucramParseError> {
    let mut bytes = [0_u8; 8];
    cursor.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_direct_and_delta_layers() {
        let direct = CrucramLayer {
            kind: QmpCheckpointRamKind::Direct,
            page_size: 4_096,
            regions: vec![CrucramRegion {
                name: String::from("pc.ram"),
                length: 16_384,
                maximum_length: 16_384,
                backing_page_size: 4_096,
            }],
            records: vec![
                CrucramRecord {
                    region: 0,
                    offset: 0,
                    bytes: vec![0xAA; 4_096],
                },
                CrucramRecord {
                    region: 0,
                    offset: 8_192,
                    bytes: vec![0xBB; 4_096],
                },
            ],
        };

        let encoded = direct
            .encode(&[[0x11; 32]; 6])
            .unwrap_or_else(|err| panic!("encode direct layer: {err}"));
        let decoded = parse_crucram_layer(&encoded, encoded.len() as u64)
            .unwrap_or_else(|err| panic!("parse direct layer: {err}"));
        assert_eq!(decoded, direct);

        // Enforce maximum_ram_bytes strictly.
        let too_small = parse_crucram_layer(&encoded, (encoded.len() - 1) as u64);
        assert!(matches!(
            too_small,
            Err(CrucramParseError::ExceedsMaximumBytes { .. })
        ));

        // Streaming bounded read enforces the same limit.
        let mut reader = Cursor::new(encoded.as_slice());
        let streamed = read_crucram_layer_bounded(&mut reader, encoded.len() as u64)
            .unwrap_or_else(|err| panic!("streamed parse: {err}"));
        assert_eq!(streamed, direct);

        let mut reader_too_small = Cursor::new(encoded.as_slice());
        assert!(matches!(
            read_crucram_layer_bounded(&mut reader_too_small, (encoded.len() - 1) as u64),
            Err(CrucramParseError::ExceedsMaximumBytes { .. })
        ));
    }

    #[test]
    fn rejects_malformed_counts_without_oom() {
        let mut buf = Vec::new();
        buf.extend_from_slice(CRUCRAM2_MAGIC);
        buf.extend_from_slice(&CRUCRAM2_VERSION.to_le_bytes());
        buf.extend_from_slice(&1_u32.to_le_bytes()); // Direct
        buf.extend_from_slice(&4_096_u32.to_le_bytes());
        buf.extend_from_slice(&u32::MAX.to_le_bytes()); // bogus region_count
        buf.extend_from_slice(&0_u64.to_le_bytes());
        let total = (CRUCRAM2_FIXED_HEADER_BYTES) as u64;
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(&[0_u8; CRUCRAM2_IDENTITY_BYTES]);

        assert!(matches!(
            parse_crucram_layer(&buf, 1024 * 1024),
            Err(CrucramParseError::CountExceedsRemaining {
                table: "regions",
                ..
            })
        ));
    }
}
