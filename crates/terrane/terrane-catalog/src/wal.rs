//! L0 write-ahead log segments, RFC 6962 Merkle roots, hash-chain verification,
//! and bounded reader/compactor overlays (`Terrane.Wal.Segment`,
//! `Terrane.Wal.Overlay`).
//!
//! # Wire layouts
//!
//! ```text
//! wal_entry       = [bytes(ns), bytes(key), bytes(contentId(32)),
//!                    bytes(metadata), uint(attestedAt), uint(kind: 0|1)]
//! unsigned_header = [bytes(catalogId(16)), domain, bytes(writerId),
//!                    uint(seq), bytes(prevWalHash(32)), uint(baseL1Epoch),
//!                    [[bytes(packId(32)), bytes(nonce(16))], ...],
//!                    token, bytes(merkleRoot(32)), bytes(filterSummary),
//!                    bytes(signer(32)) (, callerToken)?]
//! segment_header  = [unsigned_header, bytes(signature(64))]
//! segment         = [segment_header, [wal_entry, ...]]
//! ```

use std::collections::BTreeSet;

use terrane_authz::token::{
    MAX_LINKS, domain_from_cbor, domain_to_cbor, encode_token, token_from_cbor, token_to_cbor,
};
use terrane_authz::{
    AuthzRequest, CATALOG_SPACE, Caveat, HEADS_SPACE, JOBS_SPACE, REFS_SPACE, TAGS_SPACE, Token,
    TokenSignatureScheme, Verb, WriterBinding, permits, split_components, valid_writer_id,
    well_formed, within_limits,
};
use terrane_cbor::{CborError, CborValue, Decoder, Encoder, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, valid_catalog_namespace, valid_writer_name};
use terrane_format::records::STORE_UUID_LEN;

use crate::error::CatalogError;

/// Domain-separation prefix for RFC 6962 WAL entry Merkle tree hashing.
pub const MERKLE_LEAF_DOMAIN: &[u8] = b"terrane-wal-merkle-v1";

/// Domain-separation prefix for WAL segment signatures.
pub const SEGMENT_SIG_DOMAIN: &[u8] = b"terrane-wal-segment-sig-v1";

/// Domain-separation prefix for WAL segment hash-chain identifiers.
pub const SEGMENT_ID_DOMAIN: &[u8] = b"terrane-wal-segment-id-v1";

/// Domain-separation prefix for unsigned payload recall hashes.
pub const ENTRY_UNSIGNED_DOMAIN: &[u8] = b"terrane-entry-unsigned-v1";

/// Domain-separation prefix for deterministic variant identifiers.
pub const VARIANT_ID_DOMAIN: &[u8] = b"terrane-variant-id-v1";

/// Maximum symmetric clock skew (in seconds) between writer `attested_at` and
/// object-store `server_created_at` (5 minutes).
pub const MAX_ATTEST_SKEW: u64 = 300;

/// Standard upper bound on raw encoded WAL segment size (16 MiB).
pub const MAX_STANDARD_SEGMENT_BYTES: usize = 16_777_216;

/// Zero 32-byte digest used as the genesis `prev_wal_hash` and empty watermark.
pub const GENESIS_HASH: Digest = Digest::new([0u8; 32]);

/// Computes `BLAKE3(domain || 0x00 || payload)`.
#[must_use]
pub fn domain_hash(domain: &[u8], payload: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0x00]);
    hasher.update(payload);
    Digest::new(*hasher.finalize().as_bytes())
}

/// Stack-buffered, zero-allocation streaming canonical RFC 8949 CBOR writer
/// feeding into a domain-separated `blake3::Hasher` (`domain || 0x00 || CBOR(...)`).
///
/// Buffering into an 8 KiB stack slice coalesces tiny 1-9 byte CBOR headers
/// and fields into full 8-chunk AVX2/SIMD `blake3::Hasher::update` calls with
/// zero heap allocations.
pub(crate) struct CborHashWriter {
    hasher: blake3::Hasher,
    buf: [u8; 8192],
    pos: usize,
}

impl CborHashWriter {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut writer = Self {
            hasher: blake3::Hasher::new(),
            buf: [0u8; 8192],
            pos: 0,
        };
        writer.write_raw(domain);
        writer.write_raw(&[0x00]);
        writer
    }

    #[inline]
    fn write_raw(&mut self, data: &[u8]) {
        let len = data.len();
        if len <= self.buf.len() - self.pos {
            self.buf[self.pos..self.pos + len].copy_from_slice(data);
            self.pos += len;
            return;
        }
        if self.pos > 0 {
            self.hasher.update(&self.buf[..self.pos]);
            self.pos = 0;
        }
        if len >= self.buf.len() {
            self.hasher.update(data);
        } else {
            self.buf[..len].copy_from_slice(data);
            self.pos = len;
        }
    }

    #[inline]
    fn write_head(&mut self, major: u8, n: u64) {
        let hi = major << 5;
        if n <= 23 {
            self.write_raw(&[hi | (n as u8)]);
        } else if n <= u64::from(u8::MAX) {
            self.write_raw(&[hi | 24, n as u8]);
        } else if n <= u64::from(u16::MAX) {
            let b = (n as u16).to_be_bytes();
            self.write_raw(&[hi | 25, b[0], b[1]]);
        } else if n <= u64::from(u32::MAX) {
            let b = (n as u32).to_be_bytes();
            self.write_raw(&[hi | 26, b[0], b[1], b[2], b[3]]);
        } else {
            let b = n.to_be_bytes();
            self.write_raw(&[hi | 27, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
    }

    #[inline]
    pub(crate) fn write_uint(&mut self, n: u64) {
        self.write_head(0, n);
    }

    #[inline]
    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_head(2, bytes.len() as u64);
        self.write_raw(bytes);
    }

    #[inline]
    pub(crate) fn write_text_bytes(&mut self, bytes: &[u8]) -> Result<(), CatalogError> {
        if std::str::from_utf8(bytes).is_err() {
            return Err(CatalogError::Cbor(CborError::InvalidUtf8));
        }
        self.write_head(3, bytes.len() as u64);
        self.write_raw(bytes);
        Ok(())
    }

    #[inline]
    pub(crate) fn write_array_header(&mut self, len: u64) {
        self.write_head(4, len);
    }

    pub(crate) fn write_domain(&mut self, domain: &Domain) -> Result<(), CatalogError> {
        match domain {
            Domain::Public => {
                self.write_uint(0);
                Ok(())
            }
            Domain::Private(name) => self.write_text_bytes(name),
        }
    }

    pub(crate) fn write_wal_entry(&mut self, entry: &WalEntry) {
        self.write_array_header(6);
        self.write_bytes(&entry.ns);
        self.write_bytes(&entry.key);
        self.write_bytes(entry.content_id.as_bytes());
        self.write_bytes(&entry.metadata);
        self.write_uint(entry.attested_at);
        self.write_uint(entry.kind.tag());
    }

    pub(crate) fn finalize(mut self) -> Digest {
        if self.pos > 0 {
            self.hasher.update(&self.buf[..self.pos]);
        }
        Digest::new(*self.hasher.finalize().as_bytes())
    }
}

/// Decodes a 32-byte [`Digest`] from a CBOR byte string.
pub(crate) fn digest_from_cbor(
    value: &CborValue,
    kind: &'static str,
) -> Result<Digest, CatalogError> {
    let bytes = value
        .as_bytes()
        .ok_or(CatalogError::InvalidLayout { kind })?;
    Digest::try_from(bytes).map_err(|_| CatalogError::InvalidLayout { kind })
}

/// Lifecycle kind of a catalog entry (`Terrane.Wal.EntryKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    /// Active mapping binding `(ns, key)` to `content_id`.
    Live,
    /// Authoritative deletion marker superseding older variants for `(ns, key)`.
    Tombstone,
}

impl EntryKind {
    /// Canonical CBOR uint tag (`0 = Live`, `1 = Tombstone`).
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Live => 0,
            Self::Tombstone => 1,
        }
    }

    /// Decodes a canonical CBOR uint tag into an [`EntryKind`].
    #[must_use]
    pub const fn from_tag(tag: u64) -> Option<Self> {
        match tag {
            0 => Some(Self::Live),
            1 => Some(Self::Tombstone),
            _ => None,
        }
    }
}

/// One immutable catalog entry carried inside a WAL segment (`Terrane.Wal.WalEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    /// Catalog namespace (e.g. `b"refs"`, `b"nix"`, `b"oci"`).
    pub ns: Vec<u8>,
    /// Namespace-scoped lookup key (must not contain NUL bytes).
    pub key: Vec<u8>,
    /// 32-byte content or commit digest.
    pub content_id: Digest,
    /// Opaque surface-specific metadata bytes.
    pub metadata: Vec<u8>,
    /// Writer-attested timestamp in seconds since Unix epoch.
    pub attested_at: u64,
    /// Live mapping or tombstone.
    pub kind: EntryKind,
}

impl WalEntry {
    /// Returns whether `ns` is a valid catalog namespace and `key` contains no NUL byte.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        valid_catalog_namespace(&self.ns) && !self.key.contains(&0x00)
    }

    /// Converts this entry into its canonical 6-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.ns.clone()),
            CborValue::Bytes(self.key.clone()),
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Uint(self.attested_at),
            CborValue::Uint(self.kind.tag()),
        ])
    }

    /// Decodes a [`WalEntry`] from its canonical 6-item [`CborValue`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] or [`CatalogError::MalformedValue`]
    /// if the array shape, digest length, kind tag, or namespace/key invariants fail.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?;
        if items.len() != 6 {
            return Err(CatalogError::InvalidLayout { kind: "wal_entry" });
        }
        let ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?
            .to_vec();
        let key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?
            .to_vec();
        let content_id = digest_from_cbor(&items[2], "wal_entry")?;
        let metadata = items[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?
            .to_vec();
        let attested_at = items[4]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?;
        let kind_tag = items[5]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?;
        let kind = EntryKind::from_tag(kind_tag)
            .ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?;

        let entry = Self {
            ns,
            key,
            content_id,
            metadata,
            attested_at,
            kind,
        };
        if !entry.is_well_formed() {
            return Err(CatalogError::MalformedValue { kind: "wal_entry" });
        }
        Ok(entry)
    }

    /// Encodes this entry into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::MalformedValue`] if [`Self::is_well_formed`] is
    /// false, or [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::MalformedValue { kind: "wal_entry" });
        }
        let mut enc =
            Encoder::with_capacity(64 + self.ns.len() + self.key.len() + self.metadata.len());
        write_wal_entry_cbor(&mut enc, self);
        Ok(enc.into_bytes())
    }

    /// Decodes a [`WalEntry`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let entry = read_wal_entry_cbor(&mut dec)?;
        dec.finish().map_err(|e| map_cbor_err(e, "wal_entry"))?;
        Ok(entry)
    }
}

pub(crate) fn map_cbor_err(err: CborError, kind: &'static str) -> CatalogError {
    match err {
        CborError::UnexpectedMajorType { .. } => CatalogError::InvalidLayout { kind },
        other => CatalogError::Cbor(other),
    }
}

pub(crate) fn read_digest_cbor(
    dec: &mut Decoder<'_>,
    kind: &'static str,
) -> Result<Digest, CatalogError> {
    let raw = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, kind))?;
    Digest::try_from(raw).map_err(|_| CatalogError::InvalidLayout { kind })
}

pub(crate) fn write_domain_cbor(enc: &mut Encoder, domain: &Domain) -> Result<(), CatalogError> {
    match domain {
        Domain::Public => {
            enc.write_uint(0);
            Ok(())
        }
        Domain::Private(name) => Ok(enc.write_text_bytes(name)?),
    }
}

pub(crate) fn read_domain_cbor(
    dec: &mut Decoder<'_>,
    kind: &'static str,
) -> Result<Domain, CatalogError> {
    match dec.peek_major().map_err(|e| map_cbor_err(e, kind))? {
        0 => {
            let n = dec.read_uint().map_err(|e| map_cbor_err(e, kind))?;
            if n == 0 {
                Ok(Domain::Public)
            } else {
                Err(CatalogError::InvalidLayout { kind })
            }
        }
        3 => {
            let text = dec
                .read_text_borrowed()
                .map_err(|e| map_cbor_err(e, kind))?;
            let domain = Domain::Private(text.as_bytes().to_vec());
            if domain.is_valid() {
                Ok(domain)
            } else {
                Err(CatalogError::MalformedValue { kind })
            }
        }
        2 | 4 | 5 => Err(CatalogError::InvalidLayout { kind }),
        m => Err(CatalogError::Cbor(CborError::UnsupportedMajorType {
            major: m,
        })),
    }
}

pub(crate) fn write_wal_entry_cbor(enc: &mut Encoder, entry: &WalEntry) {
    enc.write_array_header(6);
    enc.write_bytes(&entry.ns);
    enc.write_bytes(&entry.key);
    enc.write_bytes(entry.content_id.as_bytes());
    enc.write_bytes(&entry.metadata);
    enc.write_uint(entry.attested_at);
    enc.write_uint(entry.kind.tag());
}

pub(crate) fn read_wal_entry_cbor(dec: &mut Decoder<'_>) -> Result<WalEntry, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "wal_entry"))?;
    if len != 6 {
        return Err(CatalogError::InvalidLayout { kind: "wal_entry" });
    }
    let ns = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "wal_entry"))?
        .to_vec();
    let key = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "wal_entry"))?
        .to_vec();
    let content_id = read_digest_cbor(dec, "wal_entry")?;
    let metadata = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "wal_entry"))?
        .to_vec();
    let attested_at = dec.read_uint().map_err(|e| map_cbor_err(e, "wal_entry"))?;
    let kind_tag = dec.read_uint().map_err(|e| map_cbor_err(e, "wal_entry"))?;
    let kind =
        EntryKind::from_tag(kind_tag).ok_or(CatalogError::InvalidLayout { kind: "wal_entry" })?;
    let entry = WalEntry {
        ns,
        key,
        content_id,
        metadata,
        attested_at,
        kind,
    };
    if !entry.is_well_formed() {
        return Err(CatalogError::MalformedValue { kind: "wal_entry" });
    }
    Ok(entry)
}

/// Computes the canonical unsigned-payload recall hash for `(domain, entry)`
/// (`Terrane.Wal.computeUnsignedPayloadHash`), excluding `attested_at` so a
/// recall covers replays under different timestamps.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn compute_unsigned_payload_hash(
    domain: &Domain,
    entry: &WalEntry,
) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(ENTRY_UNSIGNED_DOMAIN);
    hw.write_array_header(6);
    hw.write_domain(domain)?;
    hw.write_bytes(&entry.ns);
    hw.write_bytes(&entry.key);
    hw.write_bytes(entry.content_id.as_bytes());
    hw.write_bytes(&entry.metadata);
    hw.write_uint(entry.kind.tag());
    Ok(hw.finalize())
}

/// Computes the deterministic variant identifier for `(domain, writer_token_id, entry)`
/// (`Terrane.Wal.computeVariantId`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn compute_variant_id(
    domain: &Domain,
    writer_token_id: Digest,
    entry: &WalEntry,
) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(VARIANT_ID_DOMAIN);
    hw.write_array_header(3);
    hw.write_domain(domain)?;
    hw.write_bytes(writer_token_id.as_bytes());
    hw.write_wal_entry(entry);
    Ok(hw.finalize())
}

/// Clamps `entry.attested_at` symmetrically to
/// `[server_created_at.saturating_sub(MAX_ATTEST_SKEW), server_created_at]`
/// (`Terrane.Wal.effectiveAttestedAt`).
#[must_use]
pub fn effective_attested_at(entry: &WalEntry, server_created_at: u64) -> u64 {
    let lower = server_created_at.saturating_sub(MAX_ATTEST_SKEW);
    let upper = entry.attested_at.min(server_created_at);
    lower.max(upper)
}

/// Computes the RFC 6962 binary Merkle root over `entries` (`Terrane.Wal.merkleRoot`).
///
/// - Empty list: `domain_hash(MERKLE_LEAF_DOMAIN, &[0x02])`.
/// - Leaf node: `domain_hash(MERKLE_LEAF_DOMAIN, 0x00 || CBOR(entry))`.
/// - Inner node: `domain_hash(MERKLE_LEAF_DOMAIN, 0x01 || left || right)`.
/// - Trailing odd node at any level is promoted unchanged.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding of an entry fails.
pub fn merkle_root(entries: &[WalEntry]) -> Result<Digest, CatalogError> {
    if entries.is_empty() {
        return Ok(domain_hash(MERKLE_LEAF_DOMAIN, &[0x02]));
    }

    let mut level = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut enc =
            Encoder::with_capacity(64 + entry.ns.len() + entry.key.len() + entry.metadata.len());
        write_wal_entry_cbor(&mut enc, entry);
        let mut hasher = blake3::Hasher::new();
        hasher.update(MERKLE_LEAF_DOMAIN);
        hasher.update(&[0x00, 0x00]);
        hasher.update(enc.as_bytes());
        level.push(Digest::new(*hasher.finalize().as_bytes()));
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            if idx + 1 < level.len() {
                let mut payload = [0u8; 65];
                payload[0] = 0x01;
                payload[1..33].copy_from_slice(level[idx].as_bytes());
                payload[33..65].copy_from_slice(level[idx + 1].as_bytes());
                next.push(domain_hash(MERKLE_LEAF_DOMAIN, &payload));
                idx += 2;
            } else {
                next.push(level[idx]);
                idx += 1;
            }
        }
        level = next;
    }

    Ok(level[0])
}

/// Resource and DoS budgets enforced on pull before trusting any WAL segment
/// (`Terrane.Wal.Budget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Maximum number of entries in one WAL segment.
    pub max_entries: usize,
    /// Maximum binary Merkle tree depth (`entries.len() <= 2^max_depth`).
    pub max_depth: u32,
    /// Maximum number of delta pack references in one segment.
    pub max_delta_packs: usize,
    /// Maximum byte length of `filter_summary`.
    pub max_filter_bytes: usize,
    /// Maximum byte length of an entry's `ns`.
    pub max_ns_bytes: usize,
    /// Maximum byte length of an entry's `key`.
    pub max_key_bytes: usize,
    /// Maximum byte length of an entry's `metadata`.
    pub max_metadata_bytes: usize,
    /// Maximum token attenuation link count.
    pub max_token_links: usize,
    /// Maximum raw encoded byte length of one `.wal` segment file.
    pub max_segment_bytes: usize,
}

impl Budget {
    /// Standard conservative pull-validation budget (`Budget.standard`).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_entries: 4096,
            max_depth: 16,
            max_delta_packs: 64,
            max_filter_bytes: 65_536,
            max_ns_bytes: 255,
            max_key_bytes: 2048,
            max_metadata_bytes: 65_536,
            max_token_links: MAX_LINKS,
            max_segment_bytes: MAX_STANDARD_SEGMENT_BYTES,
        }
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::standard()
    }
}

/// Signed header of one immutable WAL segment (`Terrane.Wal.SegmentHeader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: Vec<u8>,
    /// Disclosure domain owning this WAL stream.
    pub domain: Domain,
    /// Writer identifier under `<domain>/wal/<writer_id>/`.
    pub writer_id: Vec<u8>,
    /// 1-based strictly monotonic sequence number for this writer.
    pub seq: u64,
    /// Hash of the immediately preceding segment (`GENESIS_HASH` for `seq == 1`).
    pub prev_wal_hash: Digest,
    /// L1 manifest epoch observed by the writer when constructing this segment.
    pub base_l1_epoch: u64,
    /// Nonce-qualified WAL delta packs `(pack_id, 16-byte nonce)` referenced by this segment.
    pub delta_packs: Vec<(Digest, Vec<u8>)>,
    /// Writer's capability token authorizing appends to `wal/<writer_id>`.
    pub token: Token,
    /// RFC 6962 Merkle root over the segment's entries.
    pub segment_merkle_root: Digest,
    /// Optional serialized bloom/filter summary bytes.
    pub filter_summary: Vec<u8>,
    /// Public key of the segment signer (must equal `token.holder()`).
    pub signer: Vec<u8>,
    /// Optional issuer-signed caller capability token delegated through a
    /// protocol surface gateway, supplying per-entry verified `origin_claims`
    /// and `writer_token_id` while [`Self::token`] authorizes the WAL slot.
    pub caller_token: Option<Box<Token>>,
    /// Signature over [`segment_preimage`].
    pub signature: Vec<u8>,
}

/// Returns whether `delta_packs` has pairwise-distinct pack IDs.
#[must_use]
pub fn delta_packs_distinct(delta_packs: &[(Digest, Vec<u8>)]) -> bool {
    let mut seen = BTreeSet::new();
    delta_packs.iter().all(|(pack_id, _)| seen.insert(*pack_id))
}

/// Deduplicates `delta_packs` by pack ID while preserving first-seen order
/// (`Terrane.Wal.dedupDeltaPacks`).
#[must_use]
pub fn dedup_delta_packs(delta_packs: &[(Digest, Vec<u8>)]) -> Vec<(Digest, Vec<u8>)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(delta_packs.len());
    for (pack_id, nonce) in delta_packs {
        if seen.insert(*pack_id) {
            out.push((*pack_id, nonce.clone()));
        }
    }
    out
}

impl SegmentHeader {
    /// Returns the token whose verified root claims and token ID attribute
    /// entries in this segment: [`Self::caller_token`] when delegated by a
    /// surface gateway, otherwise [`Self::token`].
    #[must_use]
    pub fn attribution_token(&self) -> &Token {
        self.caller_token.as_deref().unwrap_or(&self.token)
    }

    /// Converts the unsigned fields of this header into its canonical 11- or
    /// 12-item [`CborValue`].
    #[must_use]
    pub fn unsigned_to_cbor(&self) -> CborValue {
        let delta_packs = self
            .delta_packs
            .iter()
            .map(|(pack_id, nonce)| {
                CborValue::Array(vec![
                    CborValue::Bytes(pack_id.as_bytes().to_vec()),
                    CborValue::Bytes(nonce.clone()),
                ])
            })
            .collect();

        let mut fields = vec![
            CborValue::Bytes(self.catalog_id.clone()),
            domain_to_cbor(&self.domain),
            CborValue::Bytes(self.writer_id.clone()),
            CborValue::Uint(self.seq),
            CborValue::Bytes(self.prev_wal_hash.as_bytes().to_vec()),
            CborValue::Uint(self.base_l1_epoch),
            CborValue::Array(delta_packs),
            token_to_cbor(&self.token),
            CborValue::Bytes(self.segment_merkle_root.as_bytes().to_vec()),
            CborValue::Bytes(self.filter_summary.clone()),
            CborValue::Bytes(self.signer.clone()),
        ];
        if let Some(caller) = &self.caller_token {
            fields.push(token_to_cbor(caller));
        }
        CborValue::Array(fields)
    }

    /// Converts this header into its canonical 2-item `[unsigned_header, signature]` [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.unsigned_to_cbor(),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    /// Decodes a [`SegmentHeader`] from canonical CBOR (`segmentHeaderLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] or [`CatalogError::Authz`] on invalid input.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let outer = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "segment_header",
        })?;
        if outer.len() != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "segment_header",
            });
        }
        let items = outer[0].as_array().ok_or(CatalogError::InvalidLayout {
            kind: "segment_header",
        })?;
        if items.len() != 11 && items.len() != 12 {
            return Err(CatalogError::InvalidLayout {
                kind: "segment_header",
            });
        }
        let signature = outer[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "segment_header",
            })?
            .to_vec();

        let catalog_id = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "segment_header",
            })?
            .to_vec();
        let writer_id = items[2]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "segment_header",
            })?
            .to_vec();
        let seq = items[3].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "segment_header",
        })?;
        let base_l1_epoch = items[5].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "segment_header",
        })?;
        let filter_summary = items[9]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "segment_header",
            })?
            .to_vec();
        let signer = items[10]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "segment_header",
            })?
            .to_vec();

        if catalog_id.len() != STORE_UUID_LEN
            || !valid_writer_name(&writer_id)
            || seq == 0
            || signer.len() != 32
            || signature.len() != 64
        {
            return Err(CatalogError::MalformedValue {
                kind: "segment_header",
            });
        }

        let domain = domain_from_cbor(&items[1])?;
        let prev_wal_hash = digest_from_cbor(&items[4], "segment_header")?;
        let segment_merkle_root = digest_from_cbor(&items[8], "segment_header")?;

        let raw_packs = items[6].as_array().ok_or(CatalogError::InvalidLayout {
            kind: "segment_header.delta_packs",
        })?;
        let mut delta_packs = Vec::with_capacity(raw_packs.len());
        for pair in raw_packs {
            let pair_items = pair.as_array().ok_or(CatalogError::InvalidLayout {
                kind: "segment_header.delta_packs",
            })?;
            if pair_items.len() != 2 {
                return Err(CatalogError::InvalidLayout {
                    kind: "segment_header.delta_packs",
                });
            }
            let pack_id = digest_from_cbor(&pair_items[0], "segment_header.delta_packs")?;
            let nonce = pair_items[1]
                .as_bytes()
                .ok_or(CatalogError::InvalidLayout {
                    kind: "segment_header.delta_packs",
                })?
                .to_vec();
            if nonce.len() != NONCE_BYTES {
                return Err(CatalogError::MalformedValue {
                    kind: "segment_header.delta_packs",
                });
            }
            delta_packs.push((pack_id, nonce));
        }
        if !delta_packs_distinct(&delta_packs) {
            return Err(CatalogError::MalformedValue {
                kind: "segment_header.delta_packs",
            });
        }

        let tok = token_from_cbor(&items[7])?;
        if !well_formed(&tok) || !items[7].is_well_formed() {
            return Err(CatalogError::MalformedValue {
                kind: "segment_header.token",
            });
        }
        let re_encoded = cbor_encode(&token_to_cbor(&tok))?;
        let raw_tok = cbor_encode(&items[7])?;
        if re_encoded != raw_tok {
            return Err(CatalogError::MalformedValue {
                kind: "segment_header.token",
            });
        }

        let caller_token = if items.len() == 12 {
            let ct = token_from_cbor(&items[11])?;
            if !well_formed(&ct) || !items[11].is_well_formed() {
                return Err(CatalogError::MalformedValue {
                    kind: "segment_header.caller_token",
                });
            }
            let re_encoded_ct = cbor_encode(&token_to_cbor(&ct))?;
            let raw_ct = cbor_encode(&items[11])?;
            if re_encoded_ct != raw_ct {
                return Err(CatalogError::MalformedValue {
                    kind: "segment_header.caller_token",
                });
            }
            Some(Box::new(ct))
        } else {
            None
        };

        Ok(Self {
            catalog_id,
            domain,
            writer_id,
            seq,
            prev_wal_hash,
            base_l1_epoch,
            delta_packs,
            token: tok,
            segment_merkle_root,
            filter_summary,
            signer,
            caller_token,
            signature,
        })
    }
}

fn write_unsigned_segment_header_cbor(
    enc: &mut Encoder,
    header: &SegmentHeader,
) -> Result<(), CatalogError> {
    enc.write_array_header(if header.caller_token.is_some() {
        12
    } else {
        11
    });
    enc.write_bytes(&header.catalog_id);
    write_domain_cbor(enc, &header.domain)?;
    enc.write_bytes(&header.writer_id);
    enc.write_uint(header.seq);
    enc.write_bytes(header.prev_wal_hash.as_bytes());
    enc.write_uint(header.base_l1_epoch);
    enc.write_array_header(header.delta_packs.len() as u64);
    for (pack_id, nonce) in &header.delta_packs {
        enc.write_array_header(2);
        enc.write_bytes(pack_id.as_bytes());
        enc.write_bytes(nonce);
    }
    enc.write_value(&token_to_cbor(&header.token))?;
    enc.write_bytes(header.segment_merkle_root.as_bytes());
    enc.write_bytes(&header.filter_summary);
    enc.write_bytes(&header.signer);
    if let Some(caller) = &header.caller_token {
        enc.write_value(&token_to_cbor(caller))?;
    }
    Ok(())
}

fn write_segment_header_cbor(
    enc: &mut Encoder,
    header: &SegmentHeader,
) -> Result<(), CatalogError> {
    enc.write_array_header(2);
    write_unsigned_segment_header_cbor(enc, header)?;
    enc.write_bytes(&header.signature);
    Ok(())
}

fn read_segment_header_cbor(dec: &mut Decoder<'_>) -> Result<SegmentHeader, CatalogError> {
    let outer_len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "segment_header"))?;
    if outer_len != 2 {
        return Err(CatalogError::InvalidLayout {
            kind: "segment_header",
        });
    }
    let items_len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "segment_header"))?;
    if items_len != 11 && items_len != 12 {
        return Err(CatalogError::InvalidLayout {
            kind: "segment_header",
        });
    }
    let catalog_id = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "segment_header"))?
        .to_vec();
    let domain = read_domain_cbor(dec, "segment_header")?;
    let writer_id = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "segment_header"))?
        .to_vec();
    let seq = dec
        .read_uint()
        .map_err(|e| map_cbor_err(e, "segment_header"))?;
    let prev_wal_hash = read_digest_cbor(dec, "segment_header")?;
    let base_l1_epoch = dec
        .read_uint()
        .map_err(|e| map_cbor_err(e, "segment_header"))?;

    let pack_count = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "segment_header.delta_packs"))?;
    let mut delta_packs = Vec::with_capacity(pack_count.min(256));
    for _ in 0..pack_count {
        let pair_len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "segment_header.delta_packs"))?;
        if pair_len != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "segment_header.delta_packs",
            });
        }
        let pack_id = read_digest_cbor(dec, "segment_header.delta_packs")?;
        let nonce = dec
            .read_bytes_borrowed()
            .map_err(|e| map_cbor_err(e, "segment_header.delta_packs"))?
            .to_vec();
        if nonce.len() != NONCE_BYTES {
            return Err(CatalogError::MalformedValue {
                kind: "segment_header.delta_packs",
            });
        }
        delta_packs.push((pack_id, nonce));
    }

    let tok_val = dec
        .read_value()
        .map_err(|e| map_cbor_err(e, "segment_header.token"))?;
    let segment_merkle_root = read_digest_cbor(dec, "segment_header")?;
    let filter_summary = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "segment_header"))?
        .to_vec();
    let signer = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "segment_header"))?
        .to_vec();
    let caller_tok_val = if items_len == 12 {
        Some(
            dec.read_value()
                .map_err(|e| map_cbor_err(e, "segment_header.caller_token"))?,
        )
    } else {
        None
    };
    let signature = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "segment_header"))?
        .to_vec();

    if catalog_id.len() != STORE_UUID_LEN
        || !valid_writer_name(&writer_id)
        || seq == 0
        || signer.len() != 32
        || signature.len() != 64
    {
        return Err(CatalogError::MalformedValue {
            kind: "segment_header",
        });
    }
    if !delta_packs_distinct(&delta_packs) {
        return Err(CatalogError::MalformedValue {
            kind: "segment_header.delta_packs",
        });
    }

    let tok = token_from_cbor(&tok_val)?;
    if !well_formed(&tok) || !tok_val.is_well_formed() {
        return Err(CatalogError::MalformedValue {
            kind: "segment_header.token",
        });
    }
    let re_encoded = cbor_encode(&token_to_cbor(&tok))?;
    let raw_tok = cbor_encode(&tok_val)?;
    if re_encoded != raw_tok {
        return Err(CatalogError::MalformedValue {
            kind: "segment_header.token",
        });
    }

    let caller_token = match caller_tok_val {
        Some(ct_val) => {
            let ct = token_from_cbor(&ct_val)?;
            if !well_formed(&ct) || !ct_val.is_well_formed() {
                return Err(CatalogError::MalformedValue {
                    kind: "segment_header.caller_token",
                });
            }
            let re_encoded_ct = cbor_encode(&token_to_cbor(&ct))?;
            let raw_ct = cbor_encode(&ct_val)?;
            if re_encoded_ct != raw_ct {
                return Err(CatalogError::MalformedValue {
                    kind: "segment_header.caller_token",
                });
            }
            Some(Box::new(ct))
        }
        None => None,
    };

    Ok(SegmentHeader {
        catalog_id,
        domain,
        writer_id,
        seq,
        prev_wal_hash,
        base_l1_epoch,
        delta_packs,
        token: tok,
        segment_merkle_root,
        filter_summary,
        signer,
        caller_token,
        signature,
    })
}

/// Computes the signing preimage for `header` (`Terrane.Wal.segmentPreimage`):
/// `"terrane-wal-segment-sig-v1\0" || CBOR(unsigned_header)`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn segment_preimage(header: &SegmentHeader) -> Result<Vec<u8>, CatalogError> {
    let mut enc = Encoder::with_capacity(512);
    write_unsigned_segment_header_cbor(&mut enc, header)?;
    let encoded = enc.as_bytes();
    let mut out = Vec::with_capacity(SEGMENT_SIG_DOMAIN.len() + 1 + encoded.len());
    out.extend_from_slice(SEGMENT_SIG_DOMAIN);
    out.push(0x00);
    out.extend_from_slice(encoded);
    Ok(out)
}

/// One complete WAL segment stored under `<domain>/wal/<writer>/<seq20>.wal`
/// (`Terrane.Wal.Segment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalSegment {
    /// Signed segment header.
    pub header: SegmentHeader,
    /// Ordered catalog entries committed by `header.segment_merkle_root`.
    pub entries: Vec<WalEntry>,
}

impl WalSegment {
    /// Converts this segment into its canonical 2-item `[header, entries]` [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.header.to_cbor(),
            CborValue::Array(self.entries.iter().map(WalEntry::to_cbor).collect()),
        ])
    }

    /// Decodes a [`WalSegment`] from canonical 2-item CBOR (`segmentLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if the CBOR shape or field invariants are invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "wal_segment",
        })?;
        if items.len() != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "wal_segment",
            });
        }
        let header = SegmentHeader::from_cbor(&items[0])?;
        let raw_entries = items[1].as_array().ok_or(CatalogError::InvalidLayout {
            kind: "wal_segment",
        })?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw_entry in raw_entries {
            entries.push(WalEntry::from_cbor(raw_entry)?);
        }
        Ok(Self { header, entries })
    }

    /// Encodes this segment into canonical CBOR bytes (`encodeSegment`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let mut enc = Encoder::with_capacity(512 + self.entries.len().saturating_mul(96));
        enc.write_array_header(2);
        write_segment_header_cbor(&mut enc, &self.header)?;
        enc.write_array_header(self.entries.len() as u64);
        for entry in &self.entries {
            write_wal_entry_cbor(&mut enc, entry);
        }
        Ok(enc.into_bytes())
    }

    /// Decodes a [`WalSegment`] from canonical CBOR bytes, enforcing
    /// `bytes.len() <= budget.max_segment_bytes` prior to CBOR parsing (`decodeSegment`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::MalformedValue`] if `bytes` exceeds
    /// `budget.max_segment_bytes`, or [`CatalogError`] on invalid CBOR/layout.
    pub fn decode_with_budget(bytes: &[u8], budget: Budget) -> Result<Self, CatalogError> {
        if bytes.len() > budget.max_segment_bytes {
            return Err(CatalogError::MalformedValue {
                kind: "wal_segment.size",
            });
        }
        let mut dec = Decoder::new(bytes);
        let top_len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "wal_segment"))?;
        if top_len != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "wal_segment",
            });
        }
        let header = read_segment_header_cbor(&mut dec)?;
        let entry_count = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "wal_segment"))?;
        let mut entries = Vec::with_capacity(entry_count.min(1024));
        for _ in 0..entry_count {
            entries.push(read_wal_entry_cbor(&mut dec)?);
        }
        dec.finish().map_err(|e| map_cbor_err(e, "wal_segment"))?;
        Ok(Self { header, entries })
    }

    /// Decodes a [`WalSegment`] using [`Budget::standard`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on size overflow or invalid CBOR/layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        Self::decode_with_budget(bytes, Budget::standard())
    }
}

/// Computes the hash-chain identifier for `segment` (`Terrane.Wal.segmentHash`):
/// `BLAKE3("terrane-wal-segment-id-v1\0" || CBOR(unsigned_header) || signature)`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn segment_hash(segment: &WalSegment) -> Result<Digest, CatalogError> {
    let mut enc = Encoder::with_capacity(512);
    write_unsigned_segment_header_cbor(&mut enc, &segment.header)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(SEGMENT_ID_DOMAIN);
    hasher.update(&[0x00]);
    hasher.update(enc.as_bytes());
    hasher.update(&segment.header.signature);
    Ok(Digest::new(*hasher.finalize().as_bytes()))
}

/// Bounded writer micro-batch accumulated before flushing to a single signed WAL
/// segment (`Terrane.Wal.MicroBatch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicroBatch {
    /// Buffered entries in FIFO insertion order.
    pub entries: Vec<WalEntry>,
    /// Supporting delta packs referenced by the buffered entries.
    pub delta_packs: Vec<(Digest, Vec<u8>)>,
    /// Entry-count flush threshold (`> 0`).
    pub max_entries: usize,
    /// Byte-size flush threshold (`> 0`).
    pub max_bytes: usize,
    /// Deduplicated delta-pack count flush threshold (`> 0`).
    pub max_delta_packs: usize,
}

impl MicroBatch {
    /// Creates an empty micro-batch buffer with the given thresholds.
    #[must_use]
    pub const fn empty(max_entries: usize, max_bytes: usize, max_delta_packs: usize) -> Self {
        Self {
            entries: Vec::new(),
            delta_packs: Vec::new(),
            max_entries,
            max_bytes,
            max_delta_packs,
        }
    }

    /// Approximate byte weight of all staged entries.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.ns.len() + e.key.len() + 32 + e.metadata.len())
            .sum()
    }

    /// Stages one entry and its optional supporting delta packs in FIFO order.
    pub fn stage_entry(&mut self, entry: WalEntry, packs: &[(Digest, Vec<u8>)]) {
        self.entries.push(entry);
        self.delta_packs.extend_from_slice(packs);
    }

    /// Returns whether the micro-batch has reached its entry, byte, or delta-pack threshold.
    #[must_use]
    pub fn should_flush(&self) -> bool {
        !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.buffered_bytes() >= self.max_bytes
                || dedup_delta_packs(&self.delta_packs).len() >= self.max_delta_packs)
    }

    /// Flushes the micro-batch into a single signed [`WalSegment`] at `(seq, prev_wal_hash)`
    /// (`MicroBatch.flushSegment`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Format`] if signing fails or [`CatalogError::Cbor`]
    /// if CBOR serialization fails.
    #[allow(clippy::too_many_arguments)]
    pub fn flush_segment<S: SignatureScheme>(
        &self,
        sig_scheme: &S,
        catalog_id: Vec<u8>,
        domain: Domain,
        writer_id: Vec<u8>,
        seq: u64,
        prev_wal_hash: Digest,
        base_l1_epoch: u64,
        token: Token,
        secret: &[u8],
        filter_summary: Vec<u8>,
    ) -> Result<WalSegment, CatalogError> {
        let signer = sig_scheme.public_key(secret)?;
        let delta_packs = dedup_delta_packs(&self.delta_packs);
        let segment_merkle_root = merkle_root(&self.entries)?;
        let mut header = SegmentHeader {
            catalog_id,
            domain,
            writer_id,
            seq,
            prev_wal_hash,
            base_l1_epoch,
            delta_packs,
            token,
            segment_merkle_root,
            filter_summary,
            signer,
            caller_token: None,
            signature: Vec::new(),
        };
        let preimage = segment_preimage(&header)?;
        header.signature = sig_scheme.sign(secret, &preimage)?;
        Ok(WalSegment {
            header,
            entries: self.entries.clone(),
        })
    }
}

/// Checks whether `segment` satisfies pull-validation resource and DoS budgets
/// (`Terrane.Wal.withinBudget`).
#[must_use]
pub fn within_budget(budget: Budget, segment: &WalSegment) -> bool {
    let Ok(encoded_seg) = segment.encode() else {
        return false;
    };
    let Ok(encoded_tok) = encode_token(&segment.header.token) else {
        return false;
    };
    let max_by_depth = 1usize.checked_shl(budget.max_depth).unwrap_or(usize::MAX);

    let caller_token_ok = match &segment.header.caller_token {
        None => true,
        Some(ct) => {
            let Ok(encoded_ct) = encode_token(ct) else {
                return false;
            };
            ct.links.len() <= budget.max_token_links && within_limits(ct, encoded_ct.len())
        }
    };

    encoded_seg.len() <= budget.max_segment_bytes
        && segment.entries.len() <= budget.max_entries
        && segment.entries.len() <= max_by_depth
        && segment.header.delta_packs.len() <= budget.max_delta_packs
        && delta_packs_distinct(&segment.header.delta_packs)
        && segment
            .header
            .delta_packs
            .iter()
            .all(|(_, nonce)| nonce.len() == NONCE_BYTES)
        && segment.header.filter_summary.len() <= budget.max_filter_bytes
        && segment.header.token.links.len() <= budget.max_token_links
        && within_limits(&segment.header.token, encoded_tok.len())
        && caller_token_ok
        && segment.entries.iter().all(|e| {
            valid_catalog_namespace(&e.ns)
                && !e.key.contains(&0x00)
                && e.ns.len() <= budget.max_ns_bytes
                && e.key.len() <= budget.max_key_bytes
                && e.metadata.len() <= budget.max_metadata_bytes
                && e.to_cbor().is_well_formed()
        })
}

/// Per-entry write authorization checked by [`validate_segment`]
/// (`Terrane.Wal.authorizesEntry`).
#[must_use]
pub fn authorizes_entry(domain: &Domain, now: u64, token: &Token, entry: &WalEntry) -> bool {
    if entry.ns == REFS_SPACE {
        let parts = split_components(&entry.key);
        let Some((first, rest)) = parts.split_first() else {
            return false;
        };
        if rest.is_empty() || !rest.iter().all(|seg| valid_utf8_name(seg)) {
            return false;
        }
        let verb = if first.as_slice() == HEADS_SPACE || first.as_slice() == JOBS_SPACE {
            Verb::Commit
        } else if first.as_slice() == TAGS_SPACE {
            Verb::Tag
        } else {
            return false;
        };
        token.scope().permits(
            now,
            &AuthzRequest {
                domain: domain.clone(),
                ref_name: Some(parts),
                verb,
            },
        )
    } else {
        !entry.ns.is_empty()
            && token.scope().permits(
                now,
                &AuthzRequest {
                    domain: domain.clone(),
                    ref_name: Some(vec![CATALOG_SPACE.to_vec(), entry.ns.clone()]),
                    verb: Verb::Commit,
                },
            )
    }
}

/// A pulled WAL segment paired with its object-store key sequence number and
/// authoritative server creation timestamp (`Terrane.Wal.PulledSegment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledSegment {
    /// Decoded WAL segment.
    pub segment: WalSegment,
    /// Sequence number parsed from `<seq20>.wal`.
    pub key_seq: u64,
    /// Authoritative object-store `Entry.created` timestamp.
    pub server_created_at: u64,
}

/// One listed object in a writer's WAL inbox (`Terrane.Wal.ListedWalObject`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedWalObject {
    /// Sequence number parsed from the object-store key.
    pub key_seq: u64,
    /// Parsed segment if CBOR decoding succeeded; `None` if corrupt/unparseable.
    pub parsed: Option<PulledSegment>,
}

/// Pull-validation outcome for one listed WAL slot (`Terrane.Wal.PulledSlot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulledSlot {
    /// Cryptographically validated segment.
    Valid(Box<PulledSegment>),
    /// Object existed at `key_seq` but failed decoding, writer binding, or validation.
    Corrupt(u64),
}

impl PulledSlot {
    /// Sequence number of this slot (`PulledSlot.seq`).
    #[must_use]
    pub const fn seq(&self) -> u64 {
        match self {
            Self::Valid(ps) => ps.segment.header.seq,
            Self::Corrupt(k) => *k,
        }
    }
}

/// Pull-based cryptographic & budget validation of one [`PulledSegment`]
/// (`Terrane.Wal.validateSegment`).
#[must_use]
pub fn validate_segment<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    pulled: &PulledSegment,
) -> bool
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    let seg = &pulled.segment;
    let h = &seg.header;

    if !within_budget(budget, seg) {
        return false;
    }
    if !well_formed(&h.token) || !h.unsigned_to_cbor().is_well_formed() {
        return false;
    }
    if h.catalog_id.len() != STORE_UUID_LEN
        || h.catalog_id != expected_catalog_id
        || &h.domain != domain
        || !h.domain.is_valid()
        || !valid_writer_id(&h.writer_id)
        || pulled.key_seq != h.seq
        || h.seq == 0
        || h.signer.len() != 32
        || h.signature.len() != 64
    {
        return false;
    }

    for entry in &seg.entries {
        if entry.attested_at > pulled.server_created_at.saturating_add(MAX_ATTEST_SKEW)
            || pulled.server_created_at > entry.attested_at.saturating_add(MAX_ATTEST_SKEW)
        {
            return false;
        }
    }

    let Ok(preimage) = segment_preimage(h) else {
        return false;
    };
    if !sig_scheme.verify(&h.signer, &preimage, &h.signature) {
        return false;
    }

    let binding = WriterBinding {
        holder: h.signer.clone(),
        domain: domain.clone(),
        writer_id: h.writer_id.clone(),
        expiry: h.token.root.expiry,
    };
    if !h
        .token
        .authorizes_writer(auth_scheme, issuers, pulled.server_created_at, &binding)
    {
        return false;
    }

    if let Some(caller) = &h.caller_token {
        if !well_formed(caller)
            || !caller.verified(auth_scheme, issuers)
            || pulled.server_created_at >= caller.root.expiry
        {
            return false;
        }
        let scope = caller.scope();
        let before_ok = scope.caveats.iter().all(|c| match c {
            Caveat::Before(t) => pulled.server_created_at < *t,
            Caveat::Ref(_) | Caveat::Provenance(_) => true,
        });
        let commit_in_domain = !scope.layers.is_empty()
            && scope.layers.iter().all(|layer| {
                layer
                    .iter()
                    .any(|g| g.domain == *domain && permits(&g.verbs, Verb::Commit))
            });
        if !before_ok || !commit_in_domain {
            return false;
        }
    }

    let Ok(root) = merkle_root(&seg.entries) else {
        return false;
    };
    if root != h.segment_merkle_root {
        return false;
    }

    seg.entries
        .iter()
        .all(|e| authorizes_entry(domain, pulled.server_created_at, &h.token, e))
}

/// Pull-based reader validator for a single writer's inbox that preserves
/// corrupt-slot presence (`Terrane.Wal.pullWriterSlots`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn pull_writer_slots<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    writer_id: &[u8],
    raw: &[ListedWalObject],
) -> Vec<PulledSlot>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    raw.iter()
        .map(|item| match &item.parsed {
            None => PulledSlot::Corrupt(item.key_seq),
            Some(ps) => {
                if ps.key_seq == item.key_seq
                    && ps.segment.header.writer_id == writer_id
                    && validate_segment(
                        sig_scheme,
                        auth_scheme,
                        issuers,
                        budget,
                        expected_catalog_id,
                        domain,
                        ps,
                    )
                {
                    PulledSlot::Valid(Box::new(ps.clone()))
                } else {
                    PulledSlot::Corrupt(item.key_seq)
                }
            }
        })
        .collect()
}

/// Pull-based reader filter skipping invalid or malformed segments fail-closed
/// (`Terrane.Wal.pullValidSegments`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn pull_valid_segments<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    writer_id: &[u8],
    raw: &[Option<PulledSegment>],
) -> Vec<PulledSegment>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    raw.iter()
        .filter_map(|item| {
            let ps = item.as_ref()?;
            if ps.segment.header.writer_id == writer_id
                && validate_segment(
                    sig_scheme,
                    auth_scheme,
                    issuers,
                    budget,
                    expected_catalog_id,
                    domain,
                    ps,
                )
            {
                Some(ps.clone())
            } else {
                None
            }
        })
        .collect()
}

/// Per-writer compacted watermark stored inside an L1 manifest (`Terrane.Wal.Watermark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watermark {
    /// Highest WAL segment sequence number folded into L1 (`0` if none).
    pub seq: u64,
    /// `segment_hash` of segment `seq` ([`GENESIS_HASH`] if `seq == 0`).
    pub wal_hash: Digest,
}

impl Default for Watermark {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Watermark {
    /// Initial watermark before any segment has been compacted.
    pub const EMPTY: Self = Self {
        seq: 0,
        wal_hash: GENESIS_HASH,
    };
}

/// A WAL entry carrying the full verified provenance of its enclosing segment
/// (`Terrane.Wal.AttributedEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedEntry {
    /// Disclosure domain.
    pub domain: Domain,
    /// Authenticated writer identifier.
    pub writer_id: Vec<u8>,
    /// WAL segment sequence number.
    pub seq: u64,
    /// Hash-chain identifier of the enclosing segment.
    pub segment_hash: Digest,
    /// Authoritative server creation timestamp of the enclosing segment.
    pub server_created_at: u64,
    /// Verified writer capability token.
    pub token: Token,
    /// Public key of the segment signer.
    pub signer: Vec<u8>,
    /// Underlying catalog entry.
    pub entry: WalEntry,
    /// Symmetrically clamped effective attestation timestamp.
    pub effective_attested_at: u64,
}

/// Attaches a pulled segment's verified provenance to every entry it contains
/// (`Terrane.Wal.attributeSegment`).
#[must_use]
pub fn attribute_segment(ps: &PulledSegment) -> Vec<AttributedEntry> {
    let h = &ps.segment.header;
    let sh = segment_hash(&ps.segment).unwrap_or(GENESIS_HASH);
    let attribution_token = h.attribution_token();
    ps.segment
        .entries
        .iter()
        .map(|entry| AttributedEntry {
            domain: h.domain.clone(),
            writer_id: h.writer_id.clone(),
            seq: h.seq,
            segment_hash: sh,
            server_created_at: ps.server_created_at,
            token: attribution_token.clone(),
            signer: h.signer.clone(),
            entry: entry.clone(),
            effective_attested_at: effective_attested_at(entry, ps.server_created_at),
        })
        .collect()
}

/// Why a writer's WAL chain was quarantined rather than retried via L1 reload
/// (`Terrane.Wal.CorruptReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptReason {
    /// Duplicate `seq` with conflicting `segment_hash`, or watermark boundary conflict.
    Equivocation,
    /// Segment at `expected_seq` has `prev_wal_hash != prev.wal_hash`.
    BrokenPrevHash,
    /// Listed WAL object at `expected_seq` failed decoding, writer binding, or validation.
    CorruptSegment,
}

/// Outcome of scanning one writer's L0 WAL segments on top of an L1 watermark
/// (`Terrane.Wal.OverlayResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayResult {
    /// Contiguous hash-chained segments validated cleanly up to `tip`.
    Ok {
        /// Attributed entries in sequence order.
        entries: Vec<AttributedEntry>,
        /// New tip watermark.
        tip: Watermark,
    },
    /// Missing sequence number detected: caller must reload the L1 manifest.
    GapDetected {
        /// Writer identifier.
        writer: Vec<u8>,
        /// First missing sequence number.
        expected_seq: u64,
    },
    /// Adversarial or corrupt WAL chain: caller quarantines this writer only.
    CorruptChain {
        /// Writer identifier.
        writer: Vec<u8>,
        /// Sequence number where corruption occurred.
        seq: u64,
        /// Cause of corruption.
        reason: CorruptReason,
    },
}

fn seg_hash_or_zero(seg: &WalSegment) -> Digest {
    segment_hash(seg).unwrap_or(GENESIS_HASH)
}

fn insert_pulled_by_seq(ps: PulledSegment, sorted: &mut Vec<PulledSegment>) {
    let ps_seq = ps.segment.header.seq;
    let ps_hash = seg_hash_or_zero(&ps.segment);
    for idx in 0..sorted.len() {
        let hd_seq = sorted[idx].segment.header.seq;
        if ps_seq < hd_seq {
            sorted.insert(idx, ps);
            return;
        }
        if ps_seq == hd_seq {
            let hd_hash = seg_hash_or_zero(&sorted[idx].segment);
            if ps_hash == hd_hash {
                if ps.server_created_at <= sorted[idx].server_created_at {
                    sorted[idx] = ps;
                }
                return;
            }
            // Conflicting hash at same seq: keep adjacent so equivocation is flagged.
            sorted.insert(idx, ps);
            return;
        }
    }
    sorted.push(ps);
}

fn sort_pulled_by_seq(segments: Vec<PulledSegment>) -> Vec<PulledSegment> {
    let mut sorted = Vec::with_capacity(segments.len());
    for ps in segments.into_iter().rev() {
        insert_pulled_by_seq(ps, &mut sorted);
    }
    sorted
}

fn insert_slot_by_seq(slot: PulledSlot, sorted: &mut Vec<PulledSlot>) {
    let s_seq = slot.seq();
    for idx in 0..sorted.len() {
        let hd_seq = sorted[idx].seq();
        if s_seq < hd_seq {
            sorted.insert(idx, slot);
            return;
        }
        if s_seq == hd_seq {
            match (&slot, &sorted[idx]) {
                (PulledSlot::Corrupt(_), PulledSlot::Corrupt(_)) => return,
                (PulledSlot::Valid(a), PulledSlot::Valid(b))
                    if seg_hash_or_zero(&a.segment) == seg_hash_or_zero(&b.segment) =>
                {
                    if a.server_created_at <= b.server_created_at {
                        sorted[idx] = slot;
                    }
                    return;
                }
                _ => {
                    // Corrupt vs Valid or conflicting hashes at same seq: keep adjacent.
                    sorted.insert(idx, slot);
                    return;
                }
            }
        }
    }
    sorted.push(slot);
}

fn sort_slots_by_seq(slots: Vec<PulledSlot>) -> Vec<PulledSlot> {
    let mut sorted = Vec::with_capacity(slots.len());
    for slot in slots.into_iter().rev() {
        insert_slot_by_seq(slot, &mut sorted);
    }
    sorted
}

/// Returns whether `validated` contains a segment for `writer` at `wm.seq > 0`
/// whose hash conflicts with `wm.wal_hash` (`Terrane.Wal.hasWatermarkEquivocation`).
#[must_use]
pub fn has_watermark_equivocation(
    writer: &[u8],
    wm: Watermark,
    validated: &[PulledSegment],
) -> bool {
    wm.seq > 0
        && validated.iter().any(|ps| {
            ps.segment.header.writer_id == writer
                && ps.segment.header.seq == wm.seq
                && seg_hash_or_zero(&ps.segment) != wm.wal_hash
        })
}

/// Scans one writer's validated L0 WAL segments against the L1 watermark `wm`
/// (`Terrane.Wal.scanWriterChain`).
#[must_use]
pub fn scan_writer_chain(
    writer: &[u8],
    wm: Watermark,
    validated: &[PulledSegment],
) -> OverlayResult {
    if has_watermark_equivocation(writer, wm, validated) {
        return OverlayResult::CorruptChain {
            writer: writer.to_vec(),
            seq: wm.seq,
            reason: CorruptReason::Equivocation,
        };
    }

    let pending: Vec<PulledSegment> = validated
        .iter()
        .filter(|ps| ps.segment.header.writer_id == writer && ps.segment.header.seq > wm.seq)
        .cloned()
        .collect();
    let sorted = sort_pulled_by_seq(pending);

    let mut prev = wm;
    let mut acc = Vec::new();
    let mut idx = 0;
    while idx < sorted.len() {
        let ps = &sorted[idx];
        let expected = prev.seq.saturating_add(1);
        let seg = &ps.segment;

        if idx + 1 < sorted.len() && seg.header.seq == sorted[idx + 1].segment.header.seq {
            if seg_hash_or_zero(seg) != seg_hash_or_zero(&sorted[idx + 1].segment) {
                return OverlayResult::CorruptChain {
                    writer: writer.to_vec(),
                    seq: seg.header.seq,
                    reason: CorruptReason::Equivocation,
                };
            }
            // Identical duplicate: skip the second copy.
            idx += 1;
            continue;
        }

        if seg.header.seq != expected {
            return OverlayResult::GapDetected {
                writer: writer.to_vec(),
                expected_seq: expected,
            };
        }
        if seg.header.prev_wal_hash != prev.wal_hash {
            return OverlayResult::CorruptChain {
                writer: writer.to_vec(),
                seq: expected,
                reason: CorruptReason::BrokenPrevHash,
            };
        }

        acc.extend(attribute_segment(ps));
        prev = Watermark {
            seq: expected,
            wal_hash: seg_hash_or_zero(seg),
        };
        idx += 1;
    }

    OverlayResult::Ok {
        entries: acc,
        tip: prev,
    }
}

/// Scans one writer's pulled WAL slots (preserving corrupt-slot presence at
/// `key_seq`) against L1 watermark `wm` (`Terrane.Wal.scanWriterSlots`).
#[must_use]
pub fn scan_writer_slots(writer: &[u8], wm: Watermark, slots: &[PulledSlot]) -> OverlayResult {
    let valid_segs: Vec<PulledSegment> = slots
        .iter()
        .filter_map(|s| match s {
            PulledSlot::Valid(ps) => Some((**ps).clone()),
            PulledSlot::Corrupt(_) => None,
        })
        .collect();

    if has_watermark_equivocation(writer, wm, &valid_segs) {
        return OverlayResult::CorruptChain {
            writer: writer.to_vec(),
            seq: wm.seq,
            reason: CorruptReason::Equivocation,
        };
    }

    if wm.seq > 0
        && slots
            .iter()
            .any(|s| matches!(s, PulledSlot::Corrupt(k) if *k == wm.seq))
    {
        return OverlayResult::CorruptChain {
            writer: writer.to_vec(),
            seq: wm.seq,
            reason: CorruptReason::CorruptSegment,
        };
    }

    let pending: Vec<PulledSlot> = slots
        .iter()
        .filter(|s| match s {
            PulledSlot::Valid(ps) => {
                ps.segment.header.writer_id == writer && ps.segment.header.seq > wm.seq
            }
            PulledSlot::Corrupt(k) => *k > wm.seq,
        })
        .cloned()
        .collect();
    let sorted = sort_slots_by_seq(pending);

    let mut prev = wm;
    let mut acc = Vec::new();
    let mut idx = 0;
    while idx < sorted.len() {
        let expected = prev.seq.saturating_add(1);
        match &sorted[idx] {
            PulledSlot::Corrupt(k) => {
                if *k != expected {
                    return OverlayResult::GapDetected {
                        writer: writer.to_vec(),
                        expected_seq: expected,
                    };
                }
                return OverlayResult::CorruptChain {
                    writer: writer.to_vec(),
                    seq: expected,
                    reason: CorruptReason::CorruptSegment,
                };
            }
            PulledSlot::Valid(ps) => {
                let seg = &ps.segment;
                if idx + 1 < sorted.len() {
                    match &sorted[idx + 1] {
                        PulledSlot::Corrupt(k) if *k == seg.header.seq => {
                            return OverlayResult::CorruptChain {
                                writer: writer.to_vec(),
                                seq: seg.header.seq,
                                reason: CorruptReason::CorruptSegment,
                            };
                        }
                        PulledSlot::Valid(next_ps)
                            if seg.header.seq == next_ps.segment.header.seq =>
                        {
                            if seg_hash_or_zero(seg) != seg_hash_or_zero(&next_ps.segment) {
                                return OverlayResult::CorruptChain {
                                    writer: writer.to_vec(),
                                    seq: seg.header.seq,
                                    reason: CorruptReason::Equivocation,
                                };
                            }
                            idx += 1;
                            continue;
                        }
                        _ => {}
                    }
                }

                if seg.header.seq != expected {
                    return OverlayResult::GapDetected {
                        writer: writer.to_vec(),
                        expected_seq: expected,
                    };
                }
                if seg.header.prev_wal_hash != prev.wal_hash {
                    return OverlayResult::CorruptChain {
                        writer: writer.to_vec(),
                        seq: expected,
                        reason: CorruptReason::BrokenPrevHash,
                    };
                }

                acc.extend(attribute_segment(ps));
                prev = Watermark {
                    seq: expected,
                    wal_hash: seg_hash_or_zero(seg),
                };
                idx += 1;
            }
        }
    }

    OverlayResult::Ok {
        entries: acc,
        tip: prev,
    }
}
