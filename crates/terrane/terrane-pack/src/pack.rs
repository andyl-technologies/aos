//! Pack binary framing, building, and scanning (`Terrane.Format.Pack`).
//!
//! # Wire format
//!
//! ```text
//! pack:    header (8 bytes), then one or more frames in ascending (kind, id) order
//!
//! header:  54 52 4E 50 41 43 4B     "TRNPACK" (7 bytes)
//!          flag                     0x00 data pack (chunks), 0x01 metadata pack
//!
//! frame:   kind      1 byte         0x00 chunk, 0x01 manifest, 0x02 node, 0x03 commit
//!          id        32 bytes       domain-separated BLAKE3 identifier of decoded bytes
//!          codec     1 byte         0x00 raw, 0x01 zstd
//!          length    4 bytes LE     byte length of stored payload
//!          stored    length bytes   raw or zstd-encoded object body
//! ```

use std::collections::BTreeMap;

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use thiserror::Error;

/// Seven-byte ASCII magic prefix at the start of every pack (`"TRNPACK"`).
pub const PACK_MAGIC: &[u8; 7] = b"TRNPACK";

/// Byte length of a pack header (`7`-byte magic + `1`-byte flag).
pub const PACK_HEADER_SIZE: usize = 8;

/// Byte length of each frame's fixed header (`1` kind + `32` id + `1` codec + `4` length).
pub const FRAME_HEADER_SIZE: usize = 38;

/// Exclusive upper bound on pack size, frame offsets, and stored body lengths (`2^32`).
pub const PACK_SIZE_LIMIT: u64 = 1u64 << 32;

/// Stored-body byte threshold at which a writer seals an open data pack (`32 MiB`).
pub const SEAL_AT: u64 = 32 * 1024 * 1024;

/// Maximum RFC 8878 zstd `WindowLog` permitted during decompression (`23`, i.e. 8 MiB).
pub const MAX_ZSTD_WINDOW_LOG: u8 = 23;

/// Returns whether objects of `kind` may be stored inside a pack (`Terrane.Format.Pack.storable`).
#[must_use]
pub const fn storable(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Chunk | Kind::Manifest | Kind::Node | Kind::Commit
    )
}

/// Returns the 1-byte wire tag for a storable object kind, or `None` for non-storable kinds.
#[must_use]
pub const fn kind_byte(kind: Kind) -> Option<u8> {
    match kind {
        Kind::Chunk => Some(0x00),
        Kind::Manifest => Some(0x01),
        Kind::Node => Some(0x02),
        Kind::Commit => Some(0x03),
        Kind::Pack | Kind::Token => None,
    }
}

/// Decodes a 1-byte frame/index kind tag into a storable [`Kind`].
#[must_use]
pub const fn kind_from_byte(byte: u8) -> Option<Kind> {
    match byte {
        0x00 => Some(Kind::Chunk),
        0x01 => Some(Kind::Manifest),
        0x02 => Some(Kind::Node),
        0x03 => Some(Kind::Commit),
        _ => None,
    }
}

/// Maximum decoded byte length permitted for a body of `kind`
/// (`Terrane.Format.Pack.maxDecompressed`).
///
/// Enforced during pack verification to bound memory usage and stop
/// decompression bombs.
#[must_use]
pub const fn max_decompressed(kind: Kind) -> usize {
    match kind {
        Kind::Chunk => 4 * 1024 * 1024,
        Kind::Manifest | Kind::Node => 16 * 1024 * 1024,
        Kind::Commit => 1024 * 1024,
        Kind::Pack | Kind::Token => 0,
    }
}

/// Maximum permitted stored frame payload length for `(codec, kind)`
/// (`Terrane.Format.Pack.maxStored`).
#[must_use]
pub const fn max_stored(codec: PackCodec, kind: Kind) -> u64 {
    let base = max_decompressed(kind) as u64;
    match codec {
        PackCodec::Raw => base,
        PackCodec::Zstd => base + 65_536,
    }
}

/// Partition flag carried in a pack's 8-byte header (`Terrane.Format.Pack.Flag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackFlag {
    /// Holds file chunks (`Kind::Chunk`) exclusively (`0x00`).
    Data,
    /// Holds manifests, directory nodes, and commits exclusively (`0x01`).
    Metadata,
}

impl PackFlag {
    /// Returns the wire byte for this flag (`0x00` or `0x01`).
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Data => 0x00,
            Self::Metadata => 0x01,
        }
    }

    /// Parses a wire flag byte (`0x00` -> `Data`, `0x01` -> `Metadata`).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Data),
            0x01 => Some(Self::Metadata),
            _ => None,
        }
    }

    /// Returns the pack flag corresponding to `kind` (`Terrane.Format.Pack.flagOfKind`).
    #[must_use]
    pub const fn of_kind(kind: Kind) -> Self {
        match kind {
            Kind::Chunk => Self::Data,
            Kind::Manifest | Kind::Node | Kind::Commit | Kind::Pack | Kind::Token => Self::Metadata,
        }
    }
}

/// Wire compression codec of a single framed body (`Terrane.Format.Pack.Codec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackCodec {
    /// Stored bytes are the uncompressed object body (`0x00`).
    Raw,
    /// Stored bytes are one RFC 8878 zstd frame (`0x01`).
    Zstd,
}

impl PackCodec {
    /// Returns the 1-byte wire tag for this codec.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Raw => 0x00,
            Self::Zstd => 0x01,
        }
    }

    /// Parses a 1-byte wire codec tag.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Raw),
            0x01 => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// Refusal reason returned by pack scanning, indexing, or verification
/// (`Terrane.Format.Pack.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PackRefusal {
    /// Pack or index bytes are syntactically invalid, empty, truncated, have
    /// trailing bytes, or reach `2^32` bytes.
    #[error("malformed pack or index bytes")]
    Malformed,

    /// Pack mixes data chunks with metadata objects or disagrees with its header flag.
    #[error("pack mixes data and metadata objects")]
    Mixed,

    /// Frames or index rows are not in strictly ascending 33-byte `(kind, id)` order.
    #[error("pack frames are not in strictly ascending (kind, id) order")]
    Unordered,

    /// A body failed decompression, exceeded `max_decompressed(kind)`, or failed digest verification.
    #[error("pack body failed decompression, size bound, or digest verification")]
    WrongBody,

    /// Pack bytes did not hash to the claimed pack identifier.
    #[error("pack bytes did not match claimed pack identifier")]
    WrongPackId,

    /// Uploaded index bytes did not match the canonical index of the pack.
    #[error("uploaded pack index did not match the pack")]
    WrongIndex,
}

/// One framed object body stored inside a pack (`Terrane.Format.Pack.Body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackBody {
    /// Object kind (`Chunk`, `Manifest`, `Node`, or `Commit`).
    pub kind: Kind,
    /// Domain-separated BLAKE3 identifier of the decoded bytes under `kind`.
    pub id: Digest,
    /// Wire codec used to encode `stored`.
    pub codec: PackCodec,
    /// Encoded payload bytes stored in the pack frame.
    pub stored: Vec<u8>,
}

impl PackBody {
    /// Constructs a [`PackCodec::Raw`] body by hashing `bytes` under `kind`.
    #[must_use]
    pub fn store_raw(kind: Kind, bytes: Vec<u8>) -> Self {
        let id = object_id(kind, &bytes);
        Self {
            kind,
            id,
            codec: PackCodec::Raw,
            stored: bytes,
        }
    }

    /// Returns the 33-byte `(kind_byte, id)` sort key used to order frames and
    /// index rows (`Terrane.Format.Pack.Body.sortKey`), or `None` if `kind` is
    /// not storable.
    #[must_use]
    pub fn sort_key(&self) -> Option<[u8; 33]> {
        let mut key = [0u8; 33];
        key[0] = kind_byte(self.kind)?;
        key[1..].copy_from_slice(self.id.as_bytes());
        Some(key)
    }

    /// Returns whether this body can be framed: storable kind and stored length `< 2^32`.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        storable(self.kind) && (self.stored.len() as u64) < PACK_SIZE_LIMIT
    }

    /// Encodes this body as a complete frame (38-byte header + stored bytes)
    /// (`Terrane.Format.Pack.frame`), returning `None` if not well-formed.
    #[must_use]
    pub fn encode_frame(&self) -> Option<Vec<u8>> {
        let k = kind_byte(self.kind)?;
        let len_u32 = u32::try_from(self.stored.len()).ok()?;
        let mut out = Vec::with_capacity(FRAME_HEADER_SIZE + self.stored.len());
        out.push(k);
        out.extend_from_slice(self.id.as_bytes());
        out.push(self.codec.byte());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&self.stored);
        Some(out)
    }
}

/// Returns the pack flag implied by `bodies` (`PackFlag::Data` when empty,
/// otherwise the flag of the first body) (`Terrane.Format.Pack.flagOf`).
#[must_use]
pub fn flag_of_bodies(bodies: &[PackBody]) -> PackFlag {
    bodies
        .first()
        .map_or(PackFlag::Data, |first| PackFlag::of_kind(first.kind))
}

/// Returns the sum of stored payload bytes across `bodies`, excluding pack and
/// frame headers (`Terrane.Format.Pack.storedSize`).
#[must_use]
pub fn stored_size(bodies: &[PackBody]) -> u64 {
    bodies
        .iter()
        .fold(0u64, |acc, b| acc.saturating_add(b.stored.len() as u64))
}

/// Returns whether an open data pack holding `bodies` has reached [`SEAL_AT`]
/// (`Terrane.Format.Pack.full`).
#[must_use]
pub fn is_full(bodies: &[PackBody]) -> bool {
    stored_size(bodies) >= SEAL_AT
}

/// Returns whether `bodies` is a valid canonical pack body sequence
/// (`Terrane.Format.Pack.wellFormed`): non-empty, every body well-formed,
/// uniform pack flag, strictly ascending 33-byte `(kind, id)` keys, and total
/// encoded pack size strictly below `2^32`.
#[must_use]
pub fn well_formed_bodies(bodies: &[PackBody]) -> bool {
    let Some(first) = bodies.first() else {
        return false;
    };
    let expected_flag = PackFlag::of_kind(first.kind);
    let mut prev_key: Option<[u8; 33]> = None;
    let mut total_bytes: u64 = PACK_HEADER_SIZE as u64;

    for body in bodies {
        if !body.is_well_formed() {
            return false;
        }
        if PackFlag::of_kind(body.kind) != expected_flag {
            return false;
        }
        let Some(key) = body.sort_key() else {
            return false;
        };
        if let Some(prev) = prev_key
            && key <= prev
        {
            return false;
        }
        prev_key = Some(key);

        let Some(next_total) = total_bytes
            .checked_add(FRAME_HEADER_SIZE as u64)
            .and_then(|v| v.checked_add(body.stored.len() as u64))
        else {
            return false;
        };
        total_bytes = next_total;
    }

    total_bytes < PACK_SIZE_LIMIT
}

/// Serializes an already well-formed, strictly ascending slice of bodies into
/// pack bytes (`Terrane.Format.Pack.build`).
///
/// Returns `None` if [`well_formed_bodies`] is `false`.
#[must_use]
pub fn build_pack(bodies: &[PackBody]) -> Option<Vec<u8>> {
    if !well_formed_bodies(bodies) {
        return None;
    }
    let total_len: usize = PACK_HEADER_SIZE
        + bodies
            .iter()
            .map(|b| FRAME_HEADER_SIZE + b.stored.len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(PACK_MAGIC);
    out.push(flag_of_bodies(bodies).byte());
    for body in bodies {
        let k = kind_byte(body.kind)?;
        let len_u32 = u32::try_from(body.stored.len()).ok()?;
        out.push(k);
        out.extend_from_slice(body.id.as_bytes());
        out.push(body.codec.byte());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&body.stored);
    }
    Some(out)
}

/// Deduplicates, sorts by 33-byte `(kind, id)`, validates, and seals bodies
/// into pack bytes (`Terrane.Format.Pack.close`).
///
/// Returns `None` if two different bodies share one `(kind, id)`, or if the
/// arranged bodies are empty, mix data and metadata, or exceed `2^32 - 1` bytes.
#[must_use]
pub fn close_pack(bodies: Vec<PackBody>) -> Option<Vec<u8>> {
    let mut builder = PackBuilder::new();
    for body in bodies {
        builder.add(body).ok()?;
    }
    builder.close().ok()
}

/// Deterministic order-independent builder for assembling and sealing a pack.
///
/// Maintains bodies in a [`BTreeMap`] keyed by the 33-byte `(kind_byte, id)`
/// sort key so insertion order never affects the resulting pack bytes.
#[derive(Debug, Default, Clone)]
pub struct PackBuilder {
    bodies: BTreeMap<[u8; 33], PackBody>,
    stored_bytes: u64,
    flag: Option<PackFlag>,
}

impl PackBuilder {
    /// Creates an empty pack builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of distinct bodies added so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bodies.len()
    }

    /// Returns whether no bodies have been added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bodies.is_empty()
    }

    /// Returns the sum of stored payload bytes across distinct bodies added so far.
    #[must_use]
    pub const fn stored_size(&self) -> u64 {
        self.stored_bytes
    }

    /// Returns whether the accumulated stored payload has reached [`SEAL_AT`].
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.stored_bytes >= SEAL_AT
    }

    /// Inserts `body` into the builder, deduplicating exact duplicates and
    /// refusing conflicting bodies with the same `(kind, id)`, non-storable
    /// kinds, or mixed data/metadata flags.
    ///
    /// # Errors
    ///
    /// Returns [`PackRefusal::Malformed`] if `body` is not well-formed or
    /// conflicts with an existing body of the same `(kind, id)`, or
    /// [`PackRefusal::Mixed`] if `body`'s flag differs from earlier bodies.
    pub fn add(&mut self, body: PackBody) -> Result<(), PackRefusal> {
        if !body.is_well_formed() {
            return Err(PackRefusal::Malformed);
        }
        let key = body.sort_key().ok_or(PackRefusal::Malformed)?;
        let body_flag = PackFlag::of_kind(body.kind);
        if let Some(existing_flag) = self.flag
            && existing_flag != body_flag
        {
            return Err(PackRefusal::Mixed);
        }

        if let Some(existing) = self.bodies.get(&key) {
            if existing == &body {
                return Ok(());
            }
            return Err(PackRefusal::Malformed);
        }

        self.flag = Some(body_flag);
        self.stored_bytes = self.stored_bytes.saturating_add(body.stored.len() as u64);
        self.bodies.insert(key, body);
        Ok(())
    }

    /// Consumes the builder and produces the canonical pack bytes (`Terrane.Format.Pack.close`).
    ///
    /// # Errors
    ///
    /// Returns [`PackRefusal::Malformed`] if no bodies were added or the sealed
    /// pack would reach `2^32` bytes.
    pub fn close(self) -> Result<Vec<u8>, PackRefusal> {
        let ordered: Vec<PackBody> = self.bodies.into_values().collect();
        build_pack(&ordered).ok_or(PackRefusal::Malformed)
    }
}

/// Zero-copy borrowed view of one framed object body inside a raw pack slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedFrame<'a> {
    /// Object kind (`Chunk`, `Manifest`, `Node`, or `Commit`).
    pub kind: Kind,
    /// Domain-separated BLAKE3 identifier of the decoded bytes under `kind`.
    pub id: Digest,
    /// Wire codec used to encode `stored`.
    pub codec: PackCodec,
    /// Borrowed encoded payload bytes stored in the pack frame.
    pub stored: &'a [u8],
}

impl BorrowedFrame<'_> {
    /// Returns the 33-byte `(kind_byte, id)` sort key used to order frames and
    /// index rows, or `None` if `kind` is not storable.
    #[must_use]
    pub fn sort_key(&self) -> Option<[u8; 33]> {
        let mut key = [0u8; 33];
        key[0] = kind_byte(self.kind)?;
        key[1..].copy_from_slice(self.id.as_bytes());
        Some(key)
    }

    /// Allocates an owned [`PackBody`] cloning `self.stored`.
    #[must_use]
    pub fn to_owned_body(&self) -> PackBody {
        PackBody {
            kind: self.kind,
            id: self.id,
            codec: self.codec,
            stored: self.stored.to_vec(),
        }
    }
}

/// Stateless parser and structural validator for raw pack bytes
/// (`Terrane.Format.Pack.{scan, scanRefusal}`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PackScanner;

impl PackScanner {
    /// Reads and validates the 8-byte pack header, returning its [`PackFlag`].
    #[must_use]
    pub fn read_flag(pack: &[u8]) -> Option<PackFlag> {
        if pack.len() < PACK_HEADER_SIZE || &pack[..7] != PACK_MAGIC {
            return None;
        }
        PackFlag::from_byte(pack[7])
    }

    /// Reads one zero-copy [`BorrowedFrame`] from the start of `bytes`,
    /// returning the borrowed frame and the remaining unread suffix without
    /// allocating payload storage.
    #[must_use]
    pub fn read_frame_borrowed(bytes: &[u8]) -> Option<(BorrowedFrame<'_>, &[u8])> {
        if bytes.len() < FRAME_HEADER_SIZE {
            return None;
        }
        let kind = kind_from_byte(bytes[0])?;
        let id = Digest::try_from(&bytes[1..33]).ok()?;
        let codec = PackCodec::from_byte(bytes[33])?;
        let length = u32::from_le_bytes([bytes[34], bytes[35], bytes[36], bytes[37]]) as usize;
        let payload_end = FRAME_HEADER_SIZE.checked_add(length)?;
        if payload_end > bytes.len() {
            return None;
        }
        let stored = &bytes[FRAME_HEADER_SIZE..payload_end];
        let rest = &bytes[payload_end..];
        Some((
            BorrowedFrame {
                kind,
                id,
                codec,
                stored,
            },
            rest,
        ))
    }

    /// Reads one frame from the start of `bytes`, returning the owned
    /// [`PackBody`] and the remaining unread suffix.
    #[must_use]
    pub fn read_frame(bytes: &[u8]) -> Option<(PackBody, &[u8])> {
        let (frame, rest) = Self::read_frame_borrowed(bytes)?;
        Some((frame.to_owned_body(), rest))
    }

    /// Scans `pack` bytes into strictly ordered zero-copy [`BorrowedFrame`]s
    /// without cloning frame payloads, returning the exact [`PackRefusal`]
    /// specified by `Terrane.Format.Pack.scanRefusal` on failure.
    ///
    /// # Errors
    ///
    /// Returns [`PackRefusal::Malformed`], [`PackRefusal::Mixed`], or
    /// [`PackRefusal::Unordered`] in specification priority order.
    pub fn scan_borrowed(pack: &[u8]) -> Result<Vec<BorrowedFrame<'_>>, PackRefusal> {
        let flag = Self::read_flag(pack).ok_or(PackRefusal::Malformed)?;
        let mut rest = &pack[PACK_HEADER_SIZE..];
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let (frame, next) = Self::read_frame_borrowed(rest).ok_or(PackRefusal::Malformed)?;
            frames.push(frame);
            rest = next;
        }

        if !frames.iter().all(|f| PackFlag::of_kind(f.kind) == flag) {
            return Err(PackRefusal::Mixed);
        }

        let mut prev_key: Option<[u8; 33]> = None;
        for frame in &frames {
            let key = frame.sort_key().ok_or(PackRefusal::Malformed)?;
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(PackRefusal::Unordered);
            }
            prev_key = Some(key);
        }

        if frames.is_empty() || (pack.len() as u64) >= PACK_SIZE_LIMIT {
            return Err(PackRefusal::Malformed);
        }

        Ok(frames)
    }

    /// Scans `pack` bytes into its strictly ordered [`PackBody`] list
    /// (`Terrane.Format.Pack.scan`), returning the exact [`PackRefusal`]
    /// specified by `Terrane.Format.Pack.scanRefusal` on failure.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`PackRefusal::Malformed`] on bad magic/flag, truncated frame, unknown
    ///   kind/codec, trailing bytes, empty pack, or pack size `>= 2^32`.
    /// - [`PackRefusal::Mixed`] if any body's kind disagrees with the header flag.
    /// - [`PackRefusal::Unordered`] if frames are not strictly ascending by `(kind, id)`.
    pub fn scan(pack: &[u8]) -> Result<Vec<PackBody>, PackRefusal> {
        let frames = Self::scan_borrowed(pack)?;
        Ok(frames.iter().map(BorrowedFrame::to_owned_body).collect())
    }

    /// Returns the refusal reason for an invalid pack (`Terrane.Format.Pack.scanRefusal`).
    ///
    /// Returns `None` if `pack` scans cleanly.
    #[must_use]
    pub fn scan_refusal(pack: &[u8]) -> Option<PackRefusal> {
        Self::scan(pack).err()
    }
}
