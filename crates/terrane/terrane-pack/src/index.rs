//! Sibling pack index encoding, strict decoding, binary-search lookup, and
//! ranged frame extraction (`Terrane.Format.PackIndex`).
//!
//! # Wire format
//!
//! ```text
//! index:   54 52 4E 50 4B 49 44 58  "TRNPKIDX" (8 bytes)
//!          pack id                  32 bytes
//!          rows                     one or more 42-byte rows in ascending (kind, id) order
//!
//! row:     kind      1 byte         0x00 chunk, 0x01 manifest, 0x02 node, 0x03 commit
//!          id        32 bytes       body identifier
//!          codec     1 byte         0x00 raw, 0x01 zstd
//!          offset    4 bytes LE     byte offset of the frame start in the pack
//!          length    4 bytes LE     byte length of the frame's stored payload
//! ```

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;

use crate::pack::{
    BorrowedFrame, FRAME_HEADER_SIZE, PACK_HEADER_SIZE, PACK_SIZE_LIMIT, PackBody, PackCodec,
    PackFlag, PackRefusal, PackScanner, kind_byte, kind_from_byte, max_stored, storable,
};

/// Eight-byte ASCII magic prefix at the start of every pack index (`"TRNPKIDX"`).
pub const INDEX_MAGIC: &[u8; 8] = b"TRNPKIDX";

/// Byte length of the fixed pack index header (`8` magic + `32` pack id).
pub const INDEX_HEADER_SIZE: usize = 40;

/// Byte length of each row in a pack index (`1` kind + `32` id + `1` codec + `4` offset + `4` length).
pub const INDEX_ROW_SIZE: usize = 42;

/// One row of a [`PackIndex`] locating a single body frame (`Terrane.Format.Pack.Row`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexRow {
    /// Storable object kind.
    pub kind: Kind,
    /// Object identifier.
    pub id: Digest,
    /// Wire codec of the frame's stored payload.
    pub codec: PackCodec,
    /// Byte offset of the first byte of the frame within the pack.
    pub offset: u64,
    /// Byte length of the frame's stored payload (the full frame is `38 + length` bytes).
    pub length: u64,
}

impl IndexRow {
    /// Returns the 33-byte `(kind_byte, id)` sort key, or `None` if `kind` is not storable.
    #[must_use]
    pub fn sort_key(&self) -> Option<[u8; 33]> {
        let mut key = [0u8; 33];
        key[0] = kind_byte(self.kind)?;
        key[1..].copy_from_slice(self.id.as_bytes());
        Some(key)
    }

    /// Computes `offset + 38 + length` using checked `u64` arithmetic.
    #[must_use]
    pub fn frame_end(&self) -> Option<u64> {
        self.offset
            .checked_add(FRAME_HEADER_SIZE as u64)?
            .checked_add(self.length)
    }

    /// Returns whether this row satisfies `Row.wellFormed`: storable kind,
    /// stored length within `max_stored(codec, kind)`, and non-overflowing
    /// frame bounds strictly below `2^32`.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        storable(self.kind)
            && self.length <= max_stored(self.codec, self.kind)
            && self.frame_end().is_some_and(|end| end < PACK_SIZE_LIMIT)
    }
}

/// Complete sibling index for one pack (`Terrane.Format.Pack.Index`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackIndex {
    /// Content-addressed identifier of the pack described by `rows`.
    pub pack: Digest,
    /// Ordered rows matching every frame in the pack.
    pub rows: Vec<IndexRow>,
}

impl PackIndex {
    /// Returns whether this index satisfies the tightened `Index.wellFormed`
    /// contract:
    ///
    /// - `rows` is non-empty.
    /// - Every row has a storable kind and non-overflowing frame end `< 2^32`.
    /// - All rows share one uniform [`PackFlag`] (`Data` or `Metadata`).
    /// - Rows are in strictly ascending 33-byte `(kind, id)` order.
    /// - Frames are contiguous beginning immediately after the 8-byte pack
    ///   header (`first.offset == 8`, and each next `row.offset == prev.frame_end()`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let Some(first) = self.rows.first() else {
            return false;
        };
        let expected_flag = PackFlag::of_kind(first.kind);
        let mut expected_offset = PACK_HEADER_SIZE as u64;
        let mut prev_key: Option<[u8; 33]> = None;

        for row in &self.rows {
            if !row.is_well_formed() {
                return false;
            }
            if PackFlag::of_kind(row.kind) != expected_flag {
                return false;
            }
            if row.offset != expected_offset {
                return false;
            }
            let Some(end) = row.frame_end() else {
                return false;
            };
            if end >= PACK_SIZE_LIMIT {
                return false;
            }
            let Some(key) = row.sort_key() else {
                return false;
            };
            if let Some(prev) = prev_key
                && key <= prev
            {
                return false;
            }
            prev_key = Some(key);
            expected_offset = end;
        }

        true
    }

    /// Binary-searches `self.rows` for `(kind, id)` (`Terrane.Format.Pack.lookup`).
    ///
    /// Returns `None` if `kind` is not storable or no row matches `(kind, id)`.
    #[must_use]
    pub fn lookup(&self, kind: Kind, id: &Digest) -> Option<&IndexRow> {
        let k = kind_byte(kind)?;
        let mut target = [0u8; 33];
        target[0] = k;
        target[1..].copy_from_slice(id.as_bytes());

        let idx = self
            .rows
            .binary_search_by(|row| {
                let mut row_key = [0u8; 33];
                row_key[0] = kind_byte(row.kind).unwrap_or(0xFF);
                row_key[1..].copy_from_slice(row.id.as_bytes());
                row_key.cmp(&target)
            })
            .ok()?;

        self.rows.get(idx)
    }
}

/// Encodes a well-formed [`PackIndex`] into its canonical wire bytes
/// (`Terrane.Format.Pack.encodeIndex`).
///
/// # Errors
///
/// Returns [`PackRefusal::Malformed`] if `index.is_well_formed()` is `false`.
pub fn encode_index(index: &PackIndex) -> Result<Vec<u8>, PackRefusal> {
    if !index.is_well_formed() {
        return Err(PackRefusal::Malformed);
    }

    let mut out = Vec::with_capacity(INDEX_HEADER_SIZE + index.rows.len() * INDEX_ROW_SIZE);
    out.extend_from_slice(INDEX_MAGIC);
    out.extend_from_slice(index.pack.as_bytes());

    for row in &index.rows {
        let k = kind_byte(row.kind).ok_or(PackRefusal::Malformed)?;
        let offset = u32::try_from(row.offset).map_err(|_| PackRefusal::Malformed)?;
        let length = u32::try_from(row.length).map_err(|_| PackRefusal::Malformed)?;
        out.push(k);
        out.extend_from_slice(row.id.as_bytes());
        out.push(row.codec.byte());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
    }

    Ok(out)
}

/// Decodes and strictly validates a [`PackIndex`] from raw bytes
/// (`Terrane.Format.Pack.decodeIndex`).
///
/// Refuses wrong magic, truncated headers, trailing partial rows, empty rows,
/// unknown kind or codec bytes, mixed data/metadata flags, out-of-order rows,
/// non-contiguous offsets, `first.offset != 8`, and overflowing frame bounds.
///
/// # Errors
///
/// Returns [`PackRefusal::Malformed`] if `bytes` do not encode a well-formed index.
pub fn decode_index(bytes: &[u8]) -> Result<PackIndex, PackRefusal> {
    if bytes.len() < INDEX_HEADER_SIZE || &bytes[..8] != INDEX_MAGIC {
        return Err(PackRefusal::Malformed);
    }
    let body = &bytes[INDEX_HEADER_SIZE..];
    let (chunks, remainder) = body.as_chunks::<INDEX_ROW_SIZE>();
    if !remainder.is_empty() {
        return Err(PackRefusal::Malformed);
    }

    let pack = Digest::try_from(&bytes[8..40]).map_err(|_| PackRefusal::Malformed)?;
    let mut rows = Vec::with_capacity(chunks.len());

    for chunk in chunks {
        let kind = kind_from_byte(chunk[0]).ok_or(PackRefusal::Malformed)?;
        let id = Digest::try_from(&chunk[1..33]).map_err(|_| PackRefusal::Malformed)?;
        let codec = PackCodec::from_byte(chunk[33]).ok_or(PackRefusal::Malformed)?;
        let offset = u64::from(u32::from_le_bytes([
            chunk[34], chunk[35], chunk[36], chunk[37],
        ]));
        let length = u64::from(u32::from_le_bytes([
            chunk[38], chunk[39], chunk[40], chunk[41],
        ]));
        rows.push(IndexRow {
            kind,
            id,
            codec,
            offset,
            length,
        });
    }

    let index = PackIndex { pack, rows };
    if !index.is_well_formed() {
        return Err(PackRefusal::Malformed);
    }

    Ok(index)
}

/// Computes the canonical [`PackIndex`] for an already-computed `pack`
/// identifier and zero-copy borrowed `frames`, avoiding both payload clones
/// and redundant full-pack BLAKE3 hashing.
///
/// # Errors
///
/// Returns [`PackRefusal::Malformed`] if `frames` cannot form a well-formed index.
pub fn index_for_pack_id_borrowed(
    pack: Digest,
    frames: &[BorrowedFrame<'_>],
) -> Result<PackIndex, PackRefusal> {
    let mut offset = PACK_HEADER_SIZE as u64;
    let mut rows = Vec::with_capacity(frames.len());

    for frame in frames {
        let length = u64::try_from(frame.stored.len()).map_err(|_| PackRefusal::Malformed)?;
        let row = IndexRow {
            kind: frame.kind,
            id: frame.id,
            codec: frame.codec,
            offset,
            length,
        };
        offset = row.frame_end().ok_or(PackRefusal::Malformed)?;
        rows.push(row);
    }

    let index = PackIndex { pack, rows };
    if !index.is_well_formed() {
        return Err(PackRefusal::Malformed);
    }

    Ok(index)
}

/// Computes the canonical [`PackIndex`] for an already-computed `pack`
/// identifier and its scanned `bodies`, avoiding a redundant full-pack BLAKE3
/// hash when the caller already verified `object_id(Kind::Pack, pack_bytes)`.
///
/// # Errors
///
/// Returns [`PackRefusal::Malformed`] if `bodies` cannot form a well-formed index.
pub fn index_for_pack_id(pack: Digest, bodies: &[PackBody]) -> Result<PackIndex, PackRefusal> {
    let mut offset = PACK_HEADER_SIZE as u64;
    let mut rows = Vec::with_capacity(bodies.len());

    for body in bodies {
        let length = u64::try_from(body.stored.len()).map_err(|_| PackRefusal::Malformed)?;
        let row = IndexRow {
            kind: body.kind,
            id: body.id,
            codec: body.codec,
            offset,
            length,
        };
        offset = row.frame_end().ok_or(PackRefusal::Malformed)?;
        rows.push(row);
    }

    let index = PackIndex { pack, rows };
    if !index.is_well_formed() {
        return Err(PackRefusal::Malformed);
    }

    Ok(index)
}

/// Computes the canonical [`PackIndex`] for `pack_bytes` given its scanned
/// `bodies` (`Terrane.Format.Pack.indexFor`).
///
/// # Errors
///
/// Returns [`PackRefusal::Malformed`] if `bodies` cannot form a well-formed index.
pub fn index_for(pack_bytes: &[u8], bodies: &[PackBody]) -> Result<PackIndex, PackRefusal> {
    let pack = object_id(Kind::Pack, pack_bytes);
    index_for_pack_id(pack, bodies)
}

/// Scans `pack_bytes` without cloning payloads and computes its canonical
/// [`PackIndex`] (`Terrane.Format.Pack.indexOf`).
///
/// # Errors
///
/// Returns [`PackRefusal`] if `pack_bytes` fails scanning or indexing.
pub fn index_of(pack_bytes: &[u8]) -> Result<PackIndex, PackRefusal> {
    let frames = PackScanner::scan_borrowed(pack_bytes)?;
    let pack = object_id(Kind::Pack, pack_bytes);
    index_for_pack_id_borrowed(pack, &frames)
}

/// Returns the total byte span of a frame whose stored payload has `length`
/// bytes: `38 + length` (`Terrane.Format.Pack.span`).
#[must_use]
pub fn span(length: u64) -> Option<u64> {
    length.checked_add(FRAME_HEADER_SIZE as u64)
}

/// Slices the byte range of `pack` that a ranged GET for `(offset, length)`
/// fetches (`Terrane.Format.Pack.range`).
#[must_use]
pub fn range(pack: &[u8], offset: u64, length: u64) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(pack.len())
        .min(pack.len());
    let wanted = span(length)
        .and_then(|s| usize::try_from(s).ok())
        .unwrap_or(usize::MAX);
    let end = start.saturating_add(wanted).min(pack.len());
    &pack[start..end]
}

/// Parses a single exact frame from a fetched byte slice (`Terrane.Format.Pack.extractFrame`).
///
/// Returns `None` if `fetched` is malformed or has trailing bytes after the frame.
#[must_use]
pub fn extract_frame(fetched: &[u8]) -> Option<PackBody> {
    let (body, rest) = PackScanner::read_frame(fetched)?;
    if rest.is_empty() { Some(body) } else { None }
}

/// Extracts the single [`PackBody`] located at `(offset, length)` in `pack`
/// (`Terrane.Format.Pack.extract`).
#[must_use]
pub fn extract(pack: &[u8], offset: u64, length: u64) -> Option<PackBody> {
    extract_frame(range(pack, offset, length))
}
