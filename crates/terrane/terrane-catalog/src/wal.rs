//! Writer-scoped WAL keys, RFC 6962 segment Merkle trees, signed segments,
//! pull-based validation, and L0/L1 chain overlay (`Terrane.Wal.*`).
//!
//! Every writer appends immutable, hash-chained segments exclusively under its
//! own prefix `<domain>/wal/<writer>/`:
//!
//! ```text
//! <domain>/wal/<writer>/<20-digit-seq>.wal              immutable WAL segment
//! <domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack    writer-scoped delta pack
//! <domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.idx     writer-scoped delta pack index
//! <domain>/wal/<writer>/PROBE/<nonce>                   prefix-scoped startup probe
//! ```
//!
//! Segment headers commit to all metadata and the RFC 6962 binary Merkle root
//! over their entries, signed once per segment under strict RFC 8032 Ed25519
//! using domain separation tag [`SEGMENT_SIG_DOMAIN`], while segment identity
//! hashes use the disjoint tag [`SEGMENT_ID_DOMAIN`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, MAX_LINKS, Token, Verb, decode_token, encode_token,
    token::token_to_cbor, well_formed, within_limits,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_format::commit::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519StrictScheme, SignatureScheme,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{KeyClass, NONCE_BYTES, PACK_STEM_LEN, SEQ_WIDTH};

use crate::CatalogError;

/// Domain separation tag for WAL segment header signatures.
pub const SEGMENT_SIG_DOMAIN: &[u8] = b"terrane-wal-segment-sig-v1";

/// Domain separation tag for WAL segment identity hashes (`prev_wal_hash` and
/// L1 watermarks). Strictly distinct from [`SEGMENT_SIG_DOMAIN`].
pub const SEGMENT_ID_DOMAIN: &[u8] = b"terrane-wal-segment-id-v1";

/// Domain separation tag for RFC 6962 binary Merkle tree nodes and leaves.
pub const MERKLE_LEAF_DOMAIN: &[u8] = b"terrane-wal-merkle-v1";

/// Domain separation tag for canonical signature-free, timestamp-free unsigned
/// entry payload digests.
pub const UNSIGNED_PAYLOAD_DOMAIN: &[u8] = b"terrane-entry-unsigned-v1";

/// Domain separation tag for deterministic `(domain, writer_token_id, entry)`
/// variant identifiers.
pub const VARIANT_ID_DOMAIN: &[u8] = b"terrane-variant-id-v1";

/// Genesis `prev_wal_hash` sentinel for segment sequence `1` (32 zero bytes).
pub const GENESIS_HASH: Digest = Digest::ZERO;

/// Required byte length of the store/catalog identity (`STORE.id`).
pub const CATALOG_ID_BYTES: usize = 16;

/// Default maximum raw encoded byte length of a single `.wal` segment (`16 MiB`).
pub const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of entries in a single WAL segment.
pub const MAX_ENTRIES: usize = 4096;

/// Default maximum binary Merkle tree depth (`entries.len() <= 2^MAX_DEPTH`).
pub const MAX_DEPTH: usize = 16;

/// Default maximum number of delta pack references in one WAL segment.
pub const MAX_DELTA_PACKS: usize = 64;

/// Default maximum byte length of `SegmentHeader::filter_summary`.
pub const MAX_FILTER_BYTES: usize = 65_536;

/// Default maximum byte length of an entry namespace.
pub const MAX_NS_BYTES: usize = 255;

/// Default maximum byte length of an entry lookup key.
pub const MAX_KEY_BYTES: usize = 2048;

/// Default maximum byte length of an entry metadata payload.
pub const MAX_METADATA_BYTES: usize = 65_536;

/// Maximum permitted clock skew (seconds) between writer-claimed `attested_at`
/// and object-store server creation time `server_created_at`.
pub const MAX_ATTEST_SKEW_SECS: u64 = 300;

/// Computes a domain-separated BLAKE3-256 digest: `BLAKE3(tag || 0x00 || body)`.
#[must_use]
pub fn domain_hash(tag: &[u8], body: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag);
    hasher.update(&[0x00]);
    hasher.update(body);
    Digest::new(*hasher.finalize().as_bytes())
}

/// Returns whether `writer` is a valid non-wildcard UTF-8 protocol name
/// (`Terrane.Wal.validWriterName`).
///
/// Rejects invalid UTF-8 names as well as `"*"` and `"**"`.
#[must_use]
pub fn valid_writer_name(writer: &[u8]) -> bool {
    valid_utf8_name(writer) && writer != b"*" && writer != b"**"
}

/// Returns whether `ns` is a valid catalog namespace
/// (`Terrane.Wal.validCatalogNamespace`).
///
/// Enforces [`valid_utf8_name`] (which forbids `0x00`, `/`, control bytes, and
/// lengths outside `1..=255`), forbids pattern wildcards `"*"` and `"**"`, and
/// forbids the reserved `"_manifest"` HTTP endpoint segment.
#[must_use]
pub fn valid_catalog_namespace(ns: &[u8]) -> bool {
    valid_utf8_name(ns) && ns != b"*" && ns != b"**" && ns != b"_manifest"
}

/// Encodes a [`Domain`] into canonical CBOR (`Uint(0)` for public, `Text(name)`
/// for private), matching `Terrane.Format.Token.domainValue`.
#[must_use]
pub(crate) fn domain_to_cbor(domain: &Domain) -> CborValue {
    match domain {
        Domain::Public => CborValue::Uint(0),
        Domain::Private(name) => CborValue::Text(name.clone()),
    }
}

/// Decodes a [`Domain`] from canonical CBOR, enforcing [`Domain::is_valid`].
#[must_use]
pub(crate) fn domain_from_cbor(value: &CborValue) -> Option<Domain> {
    match value {
        CborValue::Uint(0) => Some(Domain::Public),
        CborValue::Text(name) if valid_utf8_name(name) => Some(Domain::Private(name.clone())),
        _ => None,
    }
}

/// Returns the canonical ref path `["wal", writer]` checked when authorizing a
/// writer token for WAL appends.
#[must_use]
pub fn wal_ref_path(writer: &[u8]) -> Vec<Vec<u8>> {
    vec![b"wal".to_vec(), writer.to_vec()]
}

/// Renders the writer inbox prefix `<domain>/wal/<writer>/`.
///
/// # Errors
///
/// Returns [`CatalogError::Format`] if `domain` is invalid, or
/// [`CatalogError::InvalidWriterId`] if `writer` fails [`valid_writer_name`].
pub fn wal_prefix(domain: &Domain, writer: &[u8]) -> Result<String, CatalogError> {
    if !valid_writer_name(writer) {
        return Err(CatalogError::InvalidWriterId {
            reason: "writer name must satisfy valid_writer_name",
        });
    }
    let dom = domain.render()?;
    let writer_str = std::str::from_utf8(writer).map_err(|_| CatalogError::InvalidWriterId {
        reason: "writer name must be valid UTF-8",
    })?;
    Ok(format!("{dom}/wal/{writer_str}/"))
}

/// A key inside a writer's WAL inbox `<domain>/wal/<writer>/`
/// (`Terrane.Wal.WalKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalKey {
    /// `<domain>/wal/<writer>/<20-digit-seq>.wal` (1-indexed sequence).
    Segment {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// Strictly positive sequence number (`1..=u64::MAX`).
        seq: u64,
    },
    /// `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack`.
    DeltaPack {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// 32-byte pack digest.
        id: Digest,
        /// 16-byte per-upload nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.idx`.
    DeltaIndex {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// 32-byte pack digest.
        id: Digest,
        /// 16-byte per-upload nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/wal/<writer>/PROBE/<nonce>`.
    Probe {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// 16-byte probe nonce.
        nonce: [u8; NONCE_BYTES],
    },
}

impl WalKey {
    /// Returns the disclosure domain owning this WAL key.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::Segment { domain, .. }
            | Self::DeltaPack { domain, .. }
            | Self::DeltaIndex { domain, .. }
            | Self::Probe { domain, .. } => domain,
        }
    }

    /// Returns the writer identifier owning this WAL key.
    #[must_use]
    pub fn writer(&self) -> &[u8] {
        match self {
            Self::Segment { writer, .. }
            | Self::DeltaPack { writer, .. }
            | Self::DeltaIndex { writer, .. }
            | Self::Probe { writer, .. } => writer.as_slice(),
        }
    }

    /// Returns whether this WAL key is well-formed and writable.
    ///
    /// Segment sequences must be 1-indexed (`seq > 0`) so watermark `0`
    /// uniquely denotes an empty history.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let base_ok = self.domain().is_valid() && valid_writer_name(self.writer());
        match self {
            Self::Segment { seq, .. } => base_ok && *seq > 0,
            Self::DeltaPack { .. } | Self::DeltaIndex { .. } | Self::Probe { .. } => base_ok,
        }
    }

    /// Returns the storage key class (`Immutable` for segments and delta
    /// packs/indexes; `None` for startup probes).
    #[must_use]
    pub const fn key_class(&self) -> Option<KeyClass> {
        match self {
            Self::Segment { .. } | Self::DeltaPack { .. } | Self::DeltaIndex { .. } => {
                Some(KeyClass::Immutable)
            }
            Self::Probe { .. } => None,
        }
    }

    /// Renders this key to its canonical UTF-8 object-store path.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidWalKey`] if [`Self::is_valid`] is `false`,
    /// or [`CatalogError::Format`] if domain rendering fails.
    pub fn render(&self) -> Result<String, CatalogError> {
        if !self.is_valid() {
            return Err(CatalogError::InvalidWalKey {
                reason: "WAL key failed validation (domain, writer, or seq == 0)",
            });
        }
        let prefix = wal_prefix(self.domain(), self.writer())?;
        match self {
            Self::Segment { seq, .. } => Ok(format!("{prefix}{seq:020}.wal")),
            Self::DeltaPack { id, nonce, .. } => {
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{prefix}packs/{fan}/{id_hex}-{nonce_hex}.pack"))
            }
            Self::DeltaIndex { id, nonce, .. } => {
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{prefix}packs/{fan}/{id_hex}-{nonce_hex}.idx"))
            }
            Self::Probe { nonce, .. } => {
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{prefix}PROBE/{nonce_hex}"))
            }
        }
    }

    /// Strictly parses a canonical WAL object-store key string.
    ///
    /// Accepts exclusively strings that [`Self::render`] produces for a valid
    /// [`WalKey`], enforcing exact round-trip canonicality.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidWalKey`] if `text` is not a valid
    /// canonical WAL key.
    pub fn parse(text: &str) -> Result<Self, CatalogError> {
        let parts: Vec<&str> = text.split('/').collect();
        let (domain, rest) = parse_domain_parts(&parts).ok_or(CatalogError::InvalidWalKey {
            reason: "missing or malformed domain prefix",
        })?;

        if rest.len() < 3 || rest[0] != "wal" {
            return Err(CatalogError::InvalidWalKey {
                reason: "expected `<domain>/wal/<writer>/...`",
            });
        }

        let writer = rest[1].as_bytes().to_vec();
        let tail = &rest[2..];

        let candidate = match tail {
            [file] => {
                let stem = file
                    .strip_suffix(".wal")
                    .ok_or(CatalogError::InvalidWalKey {
                        reason: "segment key must end with `.wal`",
                    })?;
                let seq = parse_seq_20(stem).ok_or(CatalogError::InvalidWalKey {
                    reason: "segment sequence must be exactly 20 decimal digits in u64 range",
                })?;
                Self::Segment {
                    domain,
                    writer,
                    seq,
                }
            }
            ["packs", fan, file] => {
                if let Some(stem) = file.strip_suffix(".pack") {
                    let (id, nonce) = parse_pack_stem(stem).ok_or(CatalogError::InvalidWalKey {
                        reason: "malformed delta pack stem",
                    })?;
                    let id_hex = hex_encode(id.as_bytes());
                    if *fan != &id_hex[..2] {
                        return Err(CatalogError::InvalidWalKey {
                            reason: "delta pack fan-out prefix does not match digest",
                        });
                    }
                    Self::DeltaPack {
                        domain,
                        writer,
                        id,
                        nonce,
                    }
                } else if let Some(stem) = file.strip_suffix(".idx") {
                    let (id, nonce) = parse_pack_stem(stem).ok_or(CatalogError::InvalidWalKey {
                        reason: "malformed delta index stem",
                    })?;
                    let id_hex = hex_encode(id.as_bytes());
                    if *fan != &id_hex[..2] {
                        return Err(CatalogError::InvalidWalKey {
                            reason: "delta index fan-out prefix does not match digest",
                        });
                    }
                    Self::DeltaIndex {
                        domain,
                        writer,
                        id,
                        nonce,
                    }
                } else {
                    return Err(CatalogError::InvalidWalKey {
                        reason: "expected `.pack` or `.idx` under `packs/`",
                    });
                }
            }
            ["PROBE", nonce_hex] => {
                let nonce = parse_nonce(nonce_hex).ok_or(CatalogError::InvalidWalKey {
                    reason: "probe nonce must be 32 lowercase hex characters",
                })?;
                Self::Probe {
                    domain,
                    writer,
                    nonce,
                }
            }
            _ => {
                return Err(CatalogError::InvalidWalKey {
                    reason: "unrecognized WAL key path shape",
                });
            }
        };

        if !candidate.is_valid() {
            return Err(CatalogError::InvalidWalKey {
                reason: "WAL key failed semantic validation",
            });
        }
        let canonical = candidate.render()?;
        if canonical != text {
            return Err(CatalogError::InvalidWalKey {
                reason: "WAL key is not in canonical form",
            });
        }

        Ok(candidate)
    }
}

fn parse_domain_parts<'a>(parts: &'a [&'a str]) -> Option<(Domain, &'a [&'a str])> {
    let (&first, rest) = parts.split_first()?;
    if first == "public" {
        Some((Domain::Public, rest))
    } else if first == "private" {
        let (&name, tail) = rest.split_first()?;
        Some((Domain::Private(name.as_bytes().to_vec()), tail))
    } else {
        None
    }
}

pub(crate) fn parse_seq_20(text: &str) -> Option<u64> {
    if text.len() != SEQ_WIDTH {
        return None;
    }
    let mut acc = 0u64;
    for &byte in text.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

fn parse_nonce(hex_text: &str) -> Option<[u8; NONCE_BYTES]> {
    if hex_text.len() != 2 * NONCE_BYTES {
        return None;
    }
    let raw = hex_decode(hex_text).ok()?;
    raw.try_into().ok()
}

fn parse_pack_stem(stem: &str) -> Option<(Digest, [u8; NONCE_BYTES])> {
    if stem.len() != PACK_STEM_LEN || stem.as_bytes().get(64) != Some(&b'-') {
        return None;
    }
    let id_bytes = hex_decode(stem.get(..64)?).ok()?;
    let id = Digest::try_from(id_bytes.as_slice()).ok()?;
    let nonce = parse_nonce(stem.get(65..)?)?;
    Some((id, nonce))
}

/// Whether a WAL entry or multimap record carries a live realization or an
/// explicit deletion tombstone (`Terrane.EntryKind`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum EntryKind {
    /// A live realization binding.
    #[default]
    Live,
    /// An explicit deletion tombstone suppressing older realizations in scope.
    Tombstone,
}

impl EntryKind {
    /// Encodes the kind as its canonical CBOR unsigned integer tag (`0` or `1`).
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        match self {
            Self::Live => 0,
            Self::Tombstone => 1,
        }
    }

    /// Decodes a canonical CBOR unsigned integer tag into an [`EntryKind`].
    #[must_use]
    pub const fn from_u64(tag: u64) -> Option<Self> {
        match tag {
            0 => Some(Self::Live),
            1 => Some(Self::Tombstone),
            _ => None,
        }
    }
}

/// One entry appended inside a writer's WAL segment (`Terrane.Wal.WalEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    /// Multimap namespace (for example `"nix"` or `"reapi-ac"`).
    pub ns: Vec<u8>,
    /// Lookup key inside `ns` (must be `0x00`-free).
    pub key: Vec<u8>,
    /// Content-addressed payload digest (`objects/<content_id>/`).
    pub content_id: Digest,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
    /// Writer-claimed attestation timestamp in seconds, bounded against
    /// `server_created_at` on pull.
    pub attested_at: u64,
    /// Live realization or explicit deletion tombstone.
    pub kind: EntryKind,
}

impl WalEntry {
    /// Converts this entry into its canonical CBOR array representation.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.ns.clone()),
            CborValue::Bytes(self.key.clone()),
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Uint(self.attested_at),
            CborValue::Uint(self.kind.to_u64()),
        ])
    }

    /// Decodes a [`WalEntry`] from canonical CBOR, validating namespace and key
    /// invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidSegment`] if the CBOR shape, digest size,
    /// namespace, key, or kind tag is invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidSegment {
            reason: "WAL entry must be a CBOR array",
        })?;
        if items.len() != 6 {
            return Err(CatalogError::InvalidSegment {
                reason: "WAL entry array must have 6 elements",
            });
        }

        let ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "WAL entry ns must be bytes",
            })?
            .to_vec();
        let key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "WAL entry key must be bytes",
            })?
            .to_vec();

        if !valid_catalog_namespace(&ns) || key.contains(&0x00) {
            return Err(CatalogError::InvalidSegment {
                reason: "WAL entry has invalid namespace or NUL byte in key",
            });
        }

        let cid_bytes = items[2].as_bytes().ok_or(CatalogError::InvalidSegment {
            reason: "WAL entry content_id must be bytes",
        })?;
        let content_id = Digest::try_from(cid_bytes).map_err(|_| CatalogError::InvalidSegment {
            reason: "WAL entry content_id must be 32 bytes",
        })?;

        let metadata = items[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "WAL entry metadata must be bytes",
            })?
            .to_vec();
        let attested_at = items[4].as_uint().ok_or(CatalogError::InvalidSegment {
            reason: "WAL entry attested_at must be uint",
        })?;
        let kind_tag = items[5].as_uint().ok_or(CatalogError::InvalidSegment {
            reason: "WAL entry kind must be uint",
        })?;
        let kind = EntryKind::from_u64(kind_tag).ok_or(CatalogError::InvalidSegment {
            reason: "WAL entry kind tag must be 0 (Live) or 1 (Tombstone)",
        })?;

        Ok(Self {
            ns,
            key,
            content_id,
            metadata,
            attested_at,
            kind,
        })
    }

    /// Computes the canonical signature-free, timestamp-free unsigned payload
    /// hash for this entry in `domain` (`Terrane.Wal.computeUnsignedPayloadHash`).
    ///
    /// Mutating `attested_at` or raw signatures does not alter this digest,
    /// while `kind` is bound so live entries and tombstones occupy disjoint
    /// recall spaces.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn unsigned_payload_hash(&self, domain: &Domain) -> Result<Digest, CatalogError> {
        let payload = CborValue::Array(vec![
            domain_to_cbor(domain),
            CborValue::Bytes(self.ns.clone()),
            CborValue::Bytes(self.key.clone()),
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Uint(self.kind.to_u64()),
        ]);
        let encoded = cbor_encode(&payload)?;
        Ok(domain_hash(UNSIGNED_PAYLOAD_DOMAIN, &encoded))
    }

    /// Computes the deterministic `variant_id` derived from `(domain,
    /// writer_token_id, self)` (`Terrane.Wal.computeVariantId`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn variant_id(
        &self,
        domain: &Domain,
        writer_token_id: &Digest,
    ) -> Result<Digest, CatalogError> {
        let payload = CborValue::Array(vec![
            domain_to_cbor(domain),
            CborValue::Bytes(writer_token_id.as_bytes().to_vec()),
            self.to_cbor(),
        ]);
        let encoded = cbor_encode(&payload)?;
        Ok(domain_hash(VARIANT_ID_DOMAIN, &encoded))
    }
}

/// Symmetrically clamps a writer-claimed attestation timestamp to
/// `[server_created_at - MAX_ATTEST_SKEW_SECS, server_created_at]`
/// (`Terrane.Wal.effectiveAttestedAt`).
///
/// Prevents both forward clock inflation (`u64::MAX` tier hijacking) and
/// unbounded backdating (`attested_at = 0`).
#[must_use]
pub const fn effective_attested_at(claimed_attested_at: u64, server_created_at: u64) -> u64 {
    let lower = server_created_at.saturating_sub(MAX_ATTEST_SKEW_SECS);
    let upper_clamped = if claimed_attested_at < server_created_at {
        claimed_attested_at
    } else {
        server_created_at
    };
    if upper_clamped > lower {
        upper_clamped
    } else {
        lower
    }
}

/// Computes the RFC 6962 leaf hash for a single [`WalEntry`]:
/// `BLAKE3("terrane-wal-merkle-v1\0" || 0x00 || CBOR(entry))`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if canonical CBOR encoding fails.
pub fn merkle_leaf_hash(entry: &WalEntry) -> Result<Digest, CatalogError> {
    let encoded = cbor_encode(&entry.to_cbor())?;
    let mut body = Vec::with_capacity(1 + encoded.len());
    body.push(0x00);
    body.extend_from_slice(&encoded);
    Ok(domain_hash(MERKLE_LEAF_DOMAIN, &body))
}

/// Computes the RFC 6962 internal node hash for two child digests:
/// `BLAKE3("terrane-wal-merkle-v1\0" || 0x01 || left || right)`.
#[must_use]
pub fn merkle_node_hash(left: &Digest, right: &Digest) -> Digest {
    let mut body = [0u8; 1 + 64];
    body[0] = 0x01;
    body[1..33].copy_from_slice(left.as_bytes());
    body[33..65].copy_from_slice(right.as_bytes());
    domain_hash(MERKLE_LEAF_DOMAIN, &body)
}

/// Computes the RFC 6962 empty-tree sentinel hash:
/// `BLAKE3("terrane-wal-merkle-v1\0" || 0x02)`.
#[must_use]
pub fn merkle_empty_hash() -> Digest {
    domain_hash(MERKLE_LEAF_DOMAIN, &[0x02])
}

/// Computes the deterministic RFC 6962 binary Merkle root over `entries`
/// (`Terrane.Wal.merkleRoot`).
///
/// Empty entry lists hash to [`merkle_empty_hash`]. Odd trailing nodes at any
/// level are promoted unchanged to the next level.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if encoding any leaf entry fails.
pub fn segment_merkle_root(entries: &[WalEntry]) -> Result<Digest, CatalogError> {
    if entries.is_empty() {
        return Ok(merkle_empty_hash());
    }

    let mut level = Vec::with_capacity(entries.len());
    for entry in entries {
        level.push(merkle_leaf_hash(entry)?);
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx + 1 < level.len() {
            next.push(merkle_node_hash(&level[idx], &level[idx + 1]));
            idx += 2;
        }
        if idx < level.len() {
            next.push(level[idx]);
        }
        level = next;
    }

    Ok(level[0])
}

/// Resource and DoS budgets enforced before trusting any pulled WAL segment
/// (`Terrane.Wal.Budget`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullBudget {
    /// Maximum raw encoded byte length of one `.wal` segment file.
    pub max_segment_bytes: usize,
    /// Maximum number of entries in one WAL segment.
    pub max_entries: usize,
    /// Maximum binary Merkle tree depth (`entries.len() <= 2^max_depth`).
    pub max_depth: usize,
    /// Maximum number of delta pack references per segment.
    pub max_delta_packs: usize,
    /// Maximum byte length of `filter_summary`.
    pub max_filter_bytes: usize,
    /// Maximum byte length of a single entry's `ns`.
    pub max_ns_bytes: usize,
    /// Maximum byte length of a single entry's `key`.
    pub max_key_bytes: usize,
    /// Maximum byte length of a single entry's `metadata`.
    pub max_metadata_bytes: usize,
    /// Maximum token attenuation chain length.
    pub max_token_links: usize,
}

impl PullBudget {
    /// Returns the standard conservative pull-validation budget.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_segment_bytes: MAX_SEGMENT_BYTES,
            max_entries: MAX_ENTRIES,
            max_depth: MAX_DEPTH,
            max_delta_packs: MAX_DELTA_PACKS,
            max_filter_bytes: MAX_FILTER_BYTES,
            max_ns_bytes: MAX_NS_BYTES,
            max_key_bytes: MAX_KEY_BYTES,
            max_metadata_bytes: MAX_METADATA_BYTES,
            max_token_links: MAX_LINKS,
        }
    }
}

impl Default for PullBudget {
    fn default() -> Self {
        Self::standard()
    }
}

/// Signed header of one immutable WAL segment (`Terrane.Wal.SegmentHeader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    /// 16-byte store/catalog identity blocking cross-store replay.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Disclosure domain owning this segment.
    pub domain: Domain,
    /// Writer inbox identifier under `<domain>/wal/<writer_id>/`.
    pub writer_id: Vec<u8>,
    /// Strictly monotonic 1-indexed per-writer sequence number.
    pub seq: u64,
    /// Segment hash of sequence `seq - 1` ([`GENESIS_HASH`] when `seq == 1`).
    pub prev_wal_hash: Digest,
    /// L1 manifest epoch observed by the writer when constructing this segment.
    pub base_l1_epoch: u64,
    /// Nonce-qualified writer-scoped delta packs `(pack_id, nonce)`.
    pub delta_packs: Vec<(Digest, [u8; NONCE_BYTES])>,
    /// Writer capability token authorizing appends to `<domain>/wal/<writer_id>`.
    pub token: Token,
    /// RFC 6962 binary Merkle root over all entries in the segment.
    pub segment_merkle_root: Digest,
    /// Compact Bloom or zone-map filter summary over segment keys.
    pub filter_summary: Vec<u8>,
    /// Ed25519 public key that signed this segment (must equal `token.holder()`).
    pub signer: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Strict RFC 8032 Ed25519 signature over [`Self::signing_preimage`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl SegmentHeader {
    /// Builds the canonical CBOR representation of all unsigned header fields.
    #[must_use]
    pub fn unsigned_cbor(&self) -> CborValue {
        let delta_packs = self
            .delta_packs
            .iter()
            .map(|(id, nonce)| {
                CborValue::Array(vec![
                    CborValue::Bytes(id.as_bytes().to_vec()),
                    CborValue::Bytes(nonce.to_vec()),
                ])
            })
            .collect();

        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.to_vec()),
            domain_to_cbor(&self.domain),
            CborValue::Bytes(self.writer_id.clone()),
            CborValue::Uint(self.seq),
            CborValue::Bytes(self.prev_wal_hash.as_bytes().to_vec()),
            CborValue::Uint(self.base_l1_epoch),
            CborValue::Array(delta_packs),
            token_to_cbor(&self.token),
            CborValue::Bytes(self.segment_merkle_root.as_bytes().to_vec()),
            CborValue::Bytes(self.filter_summary.clone()),
            CborValue::Bytes(self.signer.to_vec()),
        ])
    }

    /// Computes the domain-separated byte preimage signed once per segment under
    /// [`SEGMENT_SIG_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn signing_preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.unsigned_cbor())?;
        let mut out = Vec::with_capacity(SEGMENT_SIG_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(SEGMENT_SIG_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Converts the full signed header `[unsigned_header, signature]` into CBOR.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.unsigned_cbor(),
            CborValue::Bytes(self.signature.to_vec()),
        ])
    }

    /// Decodes a [`SegmentHeader`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidSegment`] or [`CatalogError::Authz`] on
    /// layout, digest length, writer name, duplicate delta pack, or token
    /// well-formedness failures.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let outer = value.as_array().ok_or(CatalogError::InvalidSegment {
            reason: "segment header must be a 2-element CBOR array",
        })?;
        if outer.len() != 2 {
            return Err(CatalogError::InvalidSegment {
                reason: "segment header must have 2 elements [unsigned, signature]",
            });
        }

        let fields = outer[0].as_array().ok_or(CatalogError::InvalidSegment {
            reason: "unsigned segment header must be an 11-element CBOR array",
        })?;
        if fields.len() != 11 {
            return Err(CatalogError::InvalidSegment {
                reason: "unsigned segment header must have 11 elements",
            });
        }

        let sig_slice = outer[1].as_bytes().ok_or(CatalogError::InvalidSegment {
            reason: "segment signature must be bytes",
        })?;
        let signature: [u8; ED25519_SIGNATURE_LEN] =
            sig_slice
                .try_into()
                .map_err(|_| CatalogError::InvalidSegment {
                    reason: "segment signature must be 64 bytes",
                })?;

        let catalog_id: [u8; CATALOG_ID_BYTES] = fields[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "catalog_id must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidSegment {
                reason: "catalog_id must be 16 bytes",
            })?;

        let domain = domain_from_cbor(&fields[1]).ok_or(CatalogError::InvalidSegment {
            reason: "invalid domain in segment header",
        })?;

        let writer_id = fields[2]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "writer_id must be bytes",
            })?
            .to_vec();
        if !valid_writer_name(&writer_id) {
            return Err(CatalogError::InvalidWriterId {
                reason: "writer_id in segment header failed valid_writer_name",
            });
        }

        let seq = fields[3].as_uint().ok_or(CatalogError::InvalidSegment {
            reason: "seq must be uint",
        })?;
        if seq == 0 {
            return Err(CatalogError::InvalidSegment {
                reason: "segment seq must be >= 1",
            });
        }

        let prev_wal_hash =
            Digest::try_from(fields[4].as_bytes().ok_or(CatalogError::InvalidSegment {
                reason: "prev_wal_hash must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidSegment {
                reason: "prev_wal_hash must be 32 bytes",
            })?;

        let base_l1_epoch = fields[5].as_uint().ok_or(CatalogError::InvalidSegment {
            reason: "base_l1_epoch must be uint",
        })?;

        let raw_deltas = fields[6].as_array().ok_or(CatalogError::InvalidSegment {
            reason: "delta_packs must be an array",
        })?;
        let mut delta_packs = Vec::with_capacity(raw_deltas.len());
        let mut seen_packs = BTreeSet::new();
        for item in raw_deltas {
            let pair = item.as_array().ok_or(CatalogError::InvalidSegment {
                reason: "delta pack entry must be a 2-element array",
            })?;
            if pair.len() != 2 {
                return Err(CatalogError::InvalidSegment {
                    reason: "delta pack entry must have [id, nonce]",
                });
            }
            let pack_id =
                Digest::try_from(pair[0].as_bytes().ok_or(CatalogError::InvalidSegment {
                    reason: "delta pack id must be bytes",
                })?)
                .map_err(|_| CatalogError::InvalidSegment {
                    reason: "delta pack id must be 32 bytes",
                })?;
            let nonce: [u8; NONCE_BYTES] = pair[1]
                .as_bytes()
                .ok_or(CatalogError::InvalidSegment {
                    reason: "delta pack nonce must be bytes",
                })?
                .try_into()
                .map_err(|_| CatalogError::InvalidSegment {
                    reason: "delta pack nonce must be 16 bytes",
                })?;
            if !seen_packs.insert(pack_id) {
                return Err(CatalogError::InvalidSegment {
                    reason: "delta_packs contains duplicate pack digest",
                });
            }
            delta_packs.push((pack_id, nonce));
        }

        // Round-trip the embedded token through `decode_token` to enforce exact
        // canonical wire encoding and token well-formedness.
        let tok_encoded = cbor_encode(&fields[7])?;
        let token = decode_token(&tok_encoded)?;
        if encode_token(&token)? != tok_encoded {
            return Err(CatalogError::InvalidSegment {
                reason: "embedded token CBOR is not canonical",
            });
        }

        let segment_merkle_root =
            Digest::try_from(fields[8].as_bytes().ok_or(CatalogError::InvalidSegment {
                reason: "segment_merkle_root must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidSegment {
                reason: "segment_merkle_root must be 32 bytes",
            })?;

        let filter_summary = fields[9]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "filter_summary must be bytes",
            })?
            .to_vec();

        let signer: [u8; ED25519_PUBLIC_KEY_LEN] = fields[10]
            .as_bytes()
            .ok_or(CatalogError::InvalidSegment {
                reason: "signer must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidSegment {
                reason: "signer must be 32 bytes",
            })?;

        Ok(Self {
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
            signature,
        })
    }
}

/// One complete, signed WAL segment stored under
/// `<domain>/wal/<writer>/<seq>.wal` (`Terrane.Wal.Segment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSegment {
    /// Signed segment header committing to metadata and `segment_merkle_root`.
    pub header: SegmentHeader,
    /// Ordered batch of entries committed by `header.segment_merkle_root`.
    pub entries: Vec<WalEntry>,
}

impl SignedSegment {
    /// Constructs and signs a new [`SignedSegment`] under strict Ed25519 using
    /// `secret_seed`.
    ///
    /// Computes [`segment_merkle_root`] over `entries`, derives the 32-byte
    /// verifying key into `header.signer`, and signs [`SegmentHeader::signing_preimage`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if key derivation, Merkle root computation, or
    /// CBOR preimage encoding fails.
    pub fn sign(
        mut header: SegmentHeader,
        entries: Vec<WalEntry>,
        secret_seed: &[u8; 32],
    ) -> Result<Self, CatalogError> {
        let scheme = Ed25519StrictScheme;
        let pk_vec = scheme.public_key(secret_seed)?;
        let signer: [u8; ED25519_PUBLIC_KEY_LEN] =
            pk_vec
                .try_into()
                .map_err(|_| CatalogError::InvalidSignature {
                    reason: "derived Ed25519 public key was not 32 bytes",
                })?;

        header.signer = signer;
        header.segment_merkle_root = segment_merkle_root(&entries)?;
        let preimage = header.signing_preimage()?;
        let sig_vec = scheme.sign(secret_seed, &preimage)?;
        let signature: [u8; ED25519_SIGNATURE_LEN] =
            sig_vec
                .try_into()
                .map_err(|_| CatalogError::InvalidSignature {
                    reason: "produced Ed25519 signature was not 64 bytes",
                })?;
        header.signature = signature;

        Ok(Self { header, entries })
    }

    /// Verifies the header's strict RFC 8032 Ed25519 signature over
    /// [`SegmentHeader::signing_preimage`] and verifies that
    /// [`segment_merkle_root`] matches `header.segment_merkle_root`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if preimage or Merkle leaf encoding fails.
    pub fn verify_signature(&self) -> Result<bool, CatalogError> {
        let preimage = self.header.signing_preimage()?;
        let scheme = Ed25519StrictScheme;
        if !scheme.verify(&self.header.signer, &preimage, &self.header.signature) {
            return Ok(false);
        }
        let expected_root = segment_merkle_root(&self.entries)?;
        Ok(expected_root == self.header.segment_merkle_root)
    }

    /// Computes the canonical segment identity hash preimage under
    /// [`SEGMENT_ID_DOMAIN`] (disjoint from [`SEGMENT_SIG_DOMAIN`]).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn hash_preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.header.unsigned_cbor())?;
        let mut out =
            Vec::with_capacity(SEGMENT_ID_DOMAIN.len() + 1 + encoded.len() + ED25519_SIGNATURE_LEN);
        out.extend_from_slice(SEGMENT_ID_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        out.extend_from_slice(&self.header.signature);
        Ok(out)
    }

    /// Computes the canonical domain-separated BLAKE3 identity hash of this
    /// segment (`Terrane.Wal.segmentHash`), used as `prev_wal_hash` by segment
    /// `seq + 1` and stored in L1 watermarks.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn segment_hash(&self) -> Result<Digest, CatalogError> {
        let preimage = self.hash_preimage()?;
        Ok(Digest::new(*blake3::hash(&preimage).as_bytes()))
    }

    /// Encodes this segment to canonical CBOR bytes `[header, entries]`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let entries = self.entries.iter().map(WalEntry::to_cbor).collect();
        let value = CborValue::Array(vec![self.header.to_cbor(), CborValue::Array(entries)]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a [`SignedSegment`] from canonical CBOR bytes, enforcing
    /// `bytes.len() <= budget.max_segment_bytes` before CBOR parsing.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::BudgetExceeded`] if `bytes` exceeds
    /// `budget.max_segment_bytes`, or [`CatalogError::Cbor`] /
    /// [`CatalogError::InvalidSegment`] if decoding or validation fails.
    pub fn decode(bytes: &[u8], budget: &PullBudget) -> Result<Self, CatalogError> {
        if bytes.len() > budget.max_segment_bytes {
            return Err(CatalogError::BudgetExceeded {
                reason: "encoded WAL segment exceeds max_segment_bytes",
            });
        }
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(CatalogError::InvalidSegment {
            reason: "WAL segment must be a 2-element CBOR array",
        })?;
        if items.len() != 2 {
            return Err(CatalogError::InvalidSegment {
                reason: "WAL segment must have [header, entries]",
            });
        }

        let header = SegmentHeader::from_cbor(&items[0])?;
        let raw_entries = items[1].as_array().ok_or(CatalogError::InvalidSegment {
            reason: "WAL segment entries must be a CBOR array",
        })?;
        if raw_entries.len() > budget.max_entries {
            return Err(CatalogError::BudgetExceeded {
                reason: "WAL segment entry count exceeds max_entries",
            });
        }

        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            entries.push(WalEntry::from_cbor(raw)?);
        }

        let segment = Self { header, entries };
        segment.check_budget(budget)?;
        Ok(segment)
    }

    /// Enforces all pull-validation resource and DoS limits in `budget`
    /// (`Terrane.Wal.withinBudget`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::BudgetExceeded`] or [`CatalogError::InvalidSegment`]
    /// if any resource bound, duplicate pack check, token limit, or entry
    /// invariant is violated.
    pub fn check_budget(&self, budget: &PullBudget) -> Result<(), CatalogError> {
        let encoded_len = self.encode()?.len();
        if encoded_len > budget.max_segment_bytes {
            return Err(CatalogError::BudgetExceeded {
                reason: "encoded WAL segment exceeds max_segment_bytes",
            });
        }
        if self.entries.len() > budget.max_entries {
            return Err(CatalogError::BudgetExceeded {
                reason: "WAL entry count exceeds max_entries",
            });
        }
        let depth_cap = 1usize.checked_shl(u32::try_from(budget.max_depth).unwrap_or(u32::MAX));
        if let Some(cap) = depth_cap
            && self.entries.len() > cap
        {
            return Err(CatalogError::BudgetExceeded {
                reason: "WAL entry count exceeds 2^max_depth",
            });
        }
        if self.header.delta_packs.len() > budget.max_delta_packs {
            return Err(CatalogError::BudgetExceeded {
                reason: "delta_packs count exceeds max_delta_packs",
            });
        }

        let mut seen_packs = BTreeSet::new();
        for (pack_id, _) in &self.header.delta_packs {
            if !seen_packs.insert(*pack_id) {
                return Err(CatalogError::InvalidSegment {
                    reason: "delta_packs contains duplicate pack digest",
                });
            }
        }

        if self.header.filter_summary.len() > budget.max_filter_bytes {
            return Err(CatalogError::BudgetExceeded {
                reason: "filter_summary exceeds max_filter_bytes",
            });
        }
        if self.header.token.links.len() > budget.max_token_links {
            return Err(CatalogError::BudgetExceeded {
                reason: "token link count exceeds max_token_links",
            });
        }

        let tok_bytes = encode_token(&self.header.token)?;
        if !within_limits(&self.header.token, tok_bytes.len()) {
            return Err(CatalogError::BudgetExceeded {
                reason: "embedded token exceeds wire DoS limits",
            });
        }

        for entry in &self.entries {
            if !valid_catalog_namespace(&entry.ns) {
                return Err(CatalogError::InvalidNamespace {
                    reason: "WAL entry namespace failed valid_catalog_namespace",
                });
            }
            if entry.key.contains(&0x00) {
                return Err(CatalogError::InvalidSegment {
                    reason: "WAL entry key contains NUL byte",
                });
            }
            if entry.ns.len() > budget.max_ns_bytes {
                return Err(CatalogError::BudgetExceeded {
                    reason: "WAL entry ns exceeds max_ns_bytes",
                });
            }
            if entry.key.len() > budget.max_key_bytes {
                return Err(CatalogError::BudgetExceeded {
                    reason: "WAL entry key exceeds max_key_bytes",
                });
            }
            if entry.metadata.len() > budget.max_metadata_bytes {
                return Err(CatalogError::BudgetExceeded {
                    reason: "WAL entry metadata exceeds max_metadata_bytes",
                });
            }
        }

        Ok(())
    }
}

/// A pulled WAL segment paired with the sequence number parsed from its
/// object-store key (`<20-digit-seq>.wal`) and the object store's authoritative
/// creation timestamp (`server_created_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledSegment {
    /// Decoded signed WAL segment.
    pub segment: SignedSegment,
    /// Sequence number parsed from the object-store key.
    pub key_seq: u64,
    /// Server-observed object creation time (Unix seconds).
    pub server_created_at: u64,
}

/// One listed slot in a writer's WAL inbox, retaining `key_seq` even when
/// decoding or validation fails so corrupt objects are quarantined rather than
/// misclassified as missing-sequence gaps (`Terrane.Wal.PulledSlot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulledSlot {
    /// A cryptographically validated segment at `ps.key_seq`.
    Valid(Box<PulledSegment>),
    /// A corrupt or invalid object observed at sequence `key_seq`.
    Corrupt(u64),
}

impl PulledSlot {
    /// Wraps a [`PulledSegment`] in [`Self::Valid`].
    #[must_use]
    pub fn valid(segment: PulledSegment) -> Self {
        Self::Valid(Box::new(segment))
    }

    /// Returns the sequence number carried by this slot.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        match self {
            Self::Valid(ps) => ps.segment.header.seq,
            Self::Corrupt(seq) => *seq,
        }
    }
}

/// Performs full pull-based cryptographic, budget, clock-skew, and
/// server-time token validation of a [`PulledSegment`]
/// (`Terrane.Wal.validateSegment`).
///
/// Validates token expiry against `pulled.server_created_at` (never reader
/// pull-time `now`), preventing historical WAL segments from bricking readers
/// after short-lived writer tokens expire.
///
/// # Errors
///
/// Returns [`CatalogError`] describing the first failed budget, store/domain
/// binding, sequence binding, clock-skew, signature, Merkle root, or writer
/// authorization check.
pub fn validate_pulled_segment(
    issuers: &[Vec<u8>],
    budget: &PullBudget,
    expected_catalog_id: &[u8; CATALOG_ID_BYTES],
    domain: &Domain,
    pulled: &PulledSegment,
) -> Result<(), CatalogError> {
    let seg = &pulled.segment;
    let hdr = &seg.header;

    seg.check_budget(budget)?;

    if !well_formed(&hdr.token) {
        return Err(CatalogError::InvalidSegment {
            reason: "writer token is not wire-well-formed",
        });
    }
    if &hdr.catalog_id != expected_catalog_id {
        return Err(CatalogError::InvalidSegment {
            reason: "segment catalog_id does not match expected store identity",
        });
    }
    if &hdr.domain != domain || !hdr.domain.is_valid() {
        return Err(CatalogError::InvalidSegment {
            reason: "segment domain mismatch or invalid domain",
        });
    }
    if !valid_writer_name(&hdr.writer_id) {
        return Err(CatalogError::InvalidWriterId {
            reason: "segment writer_id failed valid_writer_name",
        });
    }
    if pulled.key_seq != hdr.seq || hdr.seq == 0 {
        return Err(CatalogError::InvalidSegment {
            reason: "object key sequence does not match positive header.seq",
        });
    }

    for entry in &seg.entries {
        let too_far_ahead = entry.attested_at
            > pulled
                .server_created_at
                .saturating_add(MAX_ATTEST_SKEW_SECS);
        let too_far_behind =
            pulled.server_created_at > entry.attested_at.saturating_add(MAX_ATTEST_SKEW_SECS);
        if too_far_ahead || too_far_behind {
            return Err(CatalogError::InvalidSegment {
                reason: "entry attested_at exceeds MAX_ATTEST_SKEW_SECS from server_created_at",
            });
        }
    }

    if !seg.verify_signature()? {
        return Err(CatalogError::InvalidSignature {
            reason: "segment Ed25519 signature or RFC 6962 Merkle root verification failed",
        });
    }

    // Verify writer token chain and scope at `server_created_at` against
    // `wal/<writer_id>` with `Verb::Commit`.
    if hdr.token.holder() != hdr.signer.as_slice() {
        return Err(CatalogError::Unauthorized {
            reason: "segment signer key does not match writer token holder",
        });
    }
    if pulled.server_created_at >= hdr.token.root.expiry {
        return Err(CatalogError::Unauthorized {
            reason: "writer token was expired at server_created_at",
        });
    }

    let wal_req = AuthzRequest {
        domain: domain.clone(),
        ref_name: Some(wal_ref_path(&hdr.writer_id)),
        verb: Verb::Commit,
    };
    if !hdr
        .token
        .scope()
        .permits(pulled.server_created_at, |_, _| 0, &wal_req)
    {
        return Err(CatalogError::Unauthorized {
            reason: "writer token scope does not authorize commit on wal/<writer_id>",
        });
    }

    let dummy_envelope = Envelope {
        method: Vec::new(),
        target: Vec::new(),
        body_hash: Vec::new(),
        timestamp: 0,
        nonce: Vec::new(),
    };
    let auth_scheme = Ed25519TokenScheme::new(&dummy_envelope);
    if !hdr.token.verified(&auth_scheme, issuers) {
        return Err(CatalogError::Unauthorized {
            reason: "writer token signature chain failed issuer verification",
        });
    }

    Ok(())
}

/// Per-writer compacted watermark stored inside an L1 manifest
/// (`Terrane.Wal.Watermark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Watermark {
    /// Highest WAL segment sequence number folded into L1 (`0` if none).
    pub seq: u64,
    /// Identity hash of segment `seq` ([`GENESIS_HASH`] when `seq == 0`).
    #[serde(with = "crate::serde_digest")]
    pub wal_hash: Digest,
}

impl Watermark {
    /// Returns the empty initial watermark `(0, GENESIS_HASH)`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            wal_hash: GENESIS_HASH,
        }
    }
}

impl Default for Watermark {
    fn default() -> Self {
        Self::empty()
    }
}

/// A WAL entry retaining the full verified provenance of its enclosing segment
/// (`Terrane.Wal.AttributedEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedEntry {
    /// Disclosure domain of the enclosing segment.
    pub domain: Domain,
    /// Writer identifier of the enclosing segment.
    pub writer_id: Vec<u8>,
    /// Sequence number of the enclosing segment.
    pub seq: u64,
    /// Identity hash of the enclosing segment.
    pub segment_hash: Digest,
    /// Authoritative server creation timestamp of the enclosing segment.
    pub server_created_at: u64,
    /// Writer capability token from the enclosing segment header.
    pub token: Token,
    /// Canonical `Token::id()` of the enclosing writer token.
    pub token_id: Digest,
    /// Issuer-bound origin claims `(key, value)` for the writer token.
    pub origin_claims: Vec<(Vec<u8>, Vec<u8>)>,
    /// Verified Ed25519 signer public key.
    pub signer: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Underlying WAL entry.
    pub entry: WalEntry,
    /// Symmetrically clamped effective attestation timestamp.
    pub effective_attested_at: u64,
}

/// Extracts default issuer-bound origin claims from a verified writer token
/// (`subject` from the issuer-signed `RootBlock`).
#[must_use]
pub fn default_token_origin_claims(token: &Token) -> Vec<(Vec<u8>, Vec<u8>)> {
    if token.root.subject.is_empty() || token.root.subject.contains(&0x00) {
        Vec::new()
    } else {
        vec![(b"subject".to_vec(), token.root.subject.clone())]
    }
}

/// Attaches a validated [`PulledSegment`]'s verified provenance to every entry
/// it contains, deriving origin claims via `origin_claims_for`.
///
/// # Errors
///
/// Returns [`CatalogError`] if computing the segment hash or `token.id()` fails.
pub fn attribute_segment_with_claims<F>(
    pulled: &PulledSegment,
    origin_claims_for: &F,
) -> Result<Vec<AttributedEntry>, CatalogError>
where
    F: Fn(&Token) -> Vec<(Vec<u8>, Vec<u8>)>,
{
    let hdr = &pulled.segment.header;
    let seg_hash = pulled.segment.segment_hash()?;
    let token_id = hdr.token.id()?;
    let claims = origin_claims_for(&hdr.token);

    let mut out = Vec::with_capacity(pulled.segment.entries.len());
    for entry in &pulled.segment.entries {
        out.push(AttributedEntry {
            domain: hdr.domain.clone(),
            writer_id: hdr.writer_id.clone(),
            seq: hdr.seq,
            segment_hash: seg_hash,
            server_created_at: pulled.server_created_at,
            token: hdr.token.clone(),
            token_id,
            origin_claims: claims.clone(),
            signer: hdr.signer,
            entry: entry.clone(),
            effective_attested_at: effective_attested_at(
                entry.attested_at,
                pulled.server_created_at,
            ),
        });
    }
    Ok(out)
}

/// Attaches a validated [`PulledSegment`]'s verified provenance to every entry
/// using [`default_token_origin_claims`].
///
/// # Errors
///
/// Returns [`CatalogError`] if computing the segment hash or `token.id()` fails.
pub fn attribute_segment(pulled: &PulledSegment) -> Result<Vec<AttributedEntry>, CatalogError> {
    attribute_segment_with_claims(pulled, &default_token_origin_claims)
}

/// Why a writer's WAL chain was quarantined rather than retried via L1 reload
/// (`Terrane.Wal.CorruptReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainCorruption {
    /// Duplicate `seq` with conflicting `segment_hash`, including at
    /// `watermark.seq` against `watermark.wal_hash`.
    Equivocation,
    /// Segment at `expected_seq` carries a `prev_wal_hash` that does not equal
    /// the preceding segment's `segment_hash`.
    BrokenPrevHash,
    /// Listed WAL object at `expected_seq` (or `watermark.seq`) failed decoding,
    /// writer-ID binding, or pull validation (object was present, not missing).
    CorruptSegment,
}

/// Outcome of scanning one writer's L0 WAL segments above an L1 watermark
/// (`Terrane.Wal.OverlayResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayResult {
    /// Contiguous hash-chained segments validated cleanly up to `tip`.
    Ok {
        /// Attributed entries in segment and entry order.
        entries: Vec<AttributedEntry>,
        /// Advanced writer watermark at the tip of the scanned chain.
        tip: Watermark,
    },
    /// Missing sequence number detected: caller should reload the L1 manifest.
    GapDetected {
        /// Writer identifier whose chain had a gap.
        writer: Vec<u8>,
        /// The next expected sequence number that was absent.
        expected_seq: u64,
    },
    /// Adversarial or corrupt WAL chain: caller quarantines this writer alone.
    CorruptChain {
        /// Offending writer identifier.
        writer: Vec<u8>,
        /// Sequence number where corruption was detected.
        seq: u64,
        /// Specific corruption cause.
        reason: ChainCorruption,
    },
}

/// Scans one writer's validated L0 WAL segments above L1 `watermark`
/// (`Terrane.Wal.scanWriterChain`).
///
/// Detects equivocation at `watermark.seq` and at any pending sequence,
/// distinguishes missing-sequence gaps ([`OverlayResult::GapDetected`]) from
/// chain corruption ([`OverlayResult::CorruptChain`]), deduplicates identical
/// copies keeping the earliest `server_created_at`, and preserves full
/// per-segment provenance on every emitted [`AttributedEntry`].
///
/// # Errors
///
/// Returns [`CatalogError`] if hashing any segment or computing `token.id()` fails.
pub fn scan_writer_chain(
    writer: &[u8],
    watermark: &Watermark,
    validated: &[PulledSegment],
) -> Result<OverlayResult, CatalogError> {
    scan_writer_chain_with_claims(writer, watermark, validated, &default_token_origin_claims)
}

/// Scans one writer's validated L0 WAL segments above L1 `watermark`, attaching
/// origin claims computed by `origin_claims_for`.
///
/// # Errors
///
/// Returns [`CatalogError`] if hashing any segment or computing `token.id()` fails.
pub fn scan_writer_chain_with_claims<F>(
    writer: &[u8],
    watermark: &Watermark,
    validated: &[PulledSegment],
    origin_claims_for: &F,
) -> Result<OverlayResult, CatalogError>
where
    F: Fn(&Token) -> Vec<(Vec<u8>, Vec<u8>)>,
{
    let slots: Vec<PulledSlot> = validated.iter().cloned().map(PulledSlot::valid).collect();
    scan_writer_slots_with_claims(writer, watermark, &slots, origin_claims_for)
}

/// Scans one writer's pulled WAL slots (retaining [`PulledSlot::Corrupt`]
/// markers) above L1 `watermark` (`Terrane.Wal.scanWriterSlots`).
///
/// Corrupt objects at `watermark.seq` or `expected_seq` are classified as
/// [`OverlayResult::CorruptChain`] with [`ChainCorruption::CorruptSegment`]
/// rather than being misclassified as [`OverlayResult::GapDetected`].
///
/// # Errors
///
/// Returns [`CatalogError`] if hashing any segment or computing `token.id()` fails.
pub fn scan_writer_slots(
    writer: &[u8],
    watermark: &Watermark,
    slots: &[PulledSlot],
) -> Result<OverlayResult, CatalogError> {
    scan_writer_slots_with_claims(writer, watermark, slots, &default_token_origin_claims)
}

/// Scans one writer's pulled WAL slots above L1 `watermark`, attaching origin
/// claims computed by `origin_claims_for`.
///
/// # Errors
///
/// Returns [`CatalogError`] if hashing any segment or computing `token.id()` fails.
pub fn scan_writer_slots_with_claims<F>(
    writer: &[u8],
    watermark: &Watermark,
    slots: &[PulledSlot],
    origin_claims_for: &F,
) -> Result<OverlayResult, CatalogError>
where
    F: Fn(&Token) -> Vec<(Vec<u8>, Vec<u8>)>,
{
    // 1. Check watermark-boundary equivocation before anything else.
    if watermark.seq > 0 {
        for slot in slots {
            if let PulledSlot::Valid(ps) = slot
                && ps.segment.header.writer_id.as_slice() == writer
                && ps.segment.header.seq == watermark.seq
                && ps.segment.segment_hash()? != watermark.wal_hash
            {
                return Ok(OverlayResult::CorruptChain {
                    writer: writer.to_vec(),
                    seq: watermark.seq,
                    reason: ChainCorruption::Equivocation,
                });
            }
        }
        // 2. Check corrupt slot directly at `watermark.seq`.
        for slot in slots {
            if let PulledSlot::Corrupt(seq) = slot
                && *seq == watermark.seq
            {
                return Ok(OverlayResult::CorruptChain {
                    writer: writer.to_vec(),
                    seq: watermark.seq,
                    reason: ChainCorruption::CorruptSegment,
                });
            }
        }
    }

    // 3. Collect pending slots strictly above `watermark.seq`, sorted by seq
    // with `.Corrupt(k)` ordered before `.Valid` at equal seq and identical
    // `(seq, hash)` valid copies deduplicated keeping earliest server_created_at.
    enum PendingSlot<'a> {
        Corrupt(u64),
        Valid(&'a PulledSegment, Digest),
    }

    impl PendingSlot<'_> {
        const fn seq(&self) -> u64 {
            match self {
                Self::Corrupt(k) => *k,
                Self::Valid(ps, _) => ps.segment.header.seq,
            }
        }
    }

    let mut pending: Vec<PendingSlot<'_>> = Vec::new();
    for slot in slots {
        match slot {
            PulledSlot::Corrupt(seq) if *seq > watermark.seq => {
                pending.push(PendingSlot::Corrupt(*seq));
            }
            PulledSlot::Valid(ps)
                if ps.segment.header.writer_id.as_slice() == writer
                    && ps.segment.header.seq > watermark.seq =>
            {
                let hash = ps.segment.segment_hash()?;
                pending.push(PendingSlot::Valid(ps, hash));
            }
            _ => {}
        }
    }

    pending.sort_by(|a, b| {
        a.seq().cmp(&b.seq()).then_with(|| match (a, b) {
            (PendingSlot::Corrupt(_), PendingSlot::Valid(_, _)) => std::cmp::Ordering::Less,
            (PendingSlot::Valid(_, _), PendingSlot::Corrupt(_)) => std::cmp::Ordering::Greater,
            (PendingSlot::Valid(pa, ha), PendingSlot::Valid(pb, hb)) => ha
                .cmp(hb)
                .then_with(|| pa.server_created_at.cmp(&pb.server_created_at)),
            (PendingSlot::Corrupt(_), PendingSlot::Corrupt(_)) => std::cmp::Ordering::Equal,
        })
    });

    // Deduplicate identical `(seq, hash)` valid copies (keeping earliest
    // `server_created_at` which sorted first) and duplicate corrupt markers.
    let mut deduped: Vec<PendingSlot<'_>> = Vec::with_capacity(pending.len());
    for item in pending {
        let is_dup = match (deduped.last(), &item) {
            (Some(PendingSlot::Corrupt(a)), PendingSlot::Corrupt(b)) => a == b,
            (Some(PendingSlot::Valid(pa, ha)), PendingSlot::Valid(pb, hb)) => {
                pa.segment.header.seq == pb.segment.header.seq && ha == hb
            }
            _ => false,
        };
        if !is_dup {
            deduped.push(item);
        }
    }

    // 4. Walk contiguous chain starting at `watermark`.
    let mut prev = *watermark;
    let mut acc = Vec::new();
    let mut idx = 0;

    while idx < deduped.len() {
        let expected = prev
            .seq
            .checked_add(1)
            .ok_or(CatalogError::InvalidSegment {
                reason: "WAL sequence number overflowed u64",
            })?;

        match &deduped[idx] {
            PendingSlot::Corrupt(k) => {
                if *k == expected {
                    return Ok(OverlayResult::CorruptChain {
                        writer: writer.to_vec(),
                        seq: expected,
                        reason: ChainCorruption::CorruptSegment,
                    });
                }
                return Ok(OverlayResult::GapDetected {
                    writer: writer.to_vec(),
                    expected_seq: expected,
                });
            }
            PendingSlot::Valid(ps, seg_hash) => {
                // Check next slot for same-seq conflict (corrupt or equivocation).
                if let Some(next) = deduped.get(idx + 1) {
                    match next {
                        PendingSlot::Corrupt(k) if *k == ps.segment.header.seq => {
                            return Ok(OverlayResult::CorruptChain {
                                writer: writer.to_vec(),
                                seq: *k,
                                reason: ChainCorruption::CorruptSegment,
                            });
                        }
                        PendingSlot::Valid(next_ps, next_hash)
                            if next_ps.segment.header.seq == ps.segment.header.seq
                                && next_hash != seg_hash =>
                        {
                            return Ok(OverlayResult::CorruptChain {
                                writer: writer.to_vec(),
                                seq: ps.segment.header.seq,
                                reason: ChainCorruption::Equivocation,
                            });
                        }
                        _ => {}
                    }
                }

                if ps.segment.header.seq != expected {
                    return Ok(OverlayResult::GapDetected {
                        writer: writer.to_vec(),
                        expected_seq: expected,
                    });
                }
                if ps.segment.header.prev_wal_hash != prev.wal_hash {
                    return Ok(OverlayResult::CorruptChain {
                        writer: writer.to_vec(),
                        seq: expected,
                        reason: ChainCorruption::BrokenPrevHash,
                    });
                }

                acc.extend(attribute_segment_with_claims(ps, origin_claims_for)?);
                prev = Watermark {
                    seq: expected,
                    wal_hash: *seg_hash,
                };
                idx += 1;
            }
        }
    }

    Ok(OverlayResult::Ok {
        entries: acc,
        tip: prev,
    })
}

/// Deduplicates nonce-qualified delta pack references by pack digest while
/// preserving first occurrence (`Terrane.Wal.dedupDeltaPacks`).
#[must_use]
pub fn dedup_delta_packs(
    packs: &[(Digest, [u8; NONCE_BYTES])],
) -> Vec<(Digest, [u8; NONCE_BYTES])> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(packs.len());
    for &(id, nonce) in packs {
        if seen.insert(id) {
            out.push((id, nonce));
        }
    }
    out
}

/// In-memory micro-batch buffer accumulating multiple [`WalEntry`] records and
/// supporting delta packs before flushing them as a single signed
/// [`SignedSegment`] (`Terrane.Wal.MicroBatch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicroBatch {
    /// Buffered entries in FIFO insertion order.
    pub entries: Vec<WalEntry>,
    /// Supporting delta packs referenced by buffered entries.
    pub delta_packs: Vec<(Digest, [u8; NONCE_BYTES])>,
    /// Entry-count flush threshold.
    pub max_entries: usize,
    /// Approximate byte-weight flush threshold.
    pub max_bytes: usize,
    /// Deduplicated delta-pack count flush threshold.
    pub max_delta_packs: usize,
}

impl MicroBatch {
    /// Creates an empty micro-batch buffer with the given flush thresholds.
    #[must_use]
    pub const fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: Vec::new(),
            delta_packs: Vec::new(),
            max_entries,
            max_bytes,
            max_delta_packs: MAX_DELTA_PACKS,
        }
    }

    /// Appends one entry and its optional supporting delta packs to the batch.
    pub fn stage_entry(&mut self, entry: WalEntry, packs: &[(Digest, [u8; NONCE_BYTES])]) {
        self.entries.push(entry);
        self.delta_packs.extend_from_slice(packs);
    }

    /// Returns the approximate byte weight across all staged entries.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.ns.len() + e.key.len() + 32 + e.metadata.len())
            .sum()
    }

    /// Returns whether the batch has reached any flush threshold.
    #[must_use]
    pub fn should_flush(&self) -> bool {
        !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.buffered_bytes() >= self.max_bytes
                || dedup_delta_packs(&self.delta_packs).len() >= self.max_delta_packs)
    }

    /// Flushes this micro-batch into a single budget-checked [`SignedSegment`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidSegment`] if the batch is empty, or
    /// [`CatalogError::BudgetExceeded`] if the resulting segment exceeds `budget`.
    #[allow(clippy::too_many_arguments)]
    pub fn flush_segment_checked(
        &self,
        budget: &PullBudget,
        catalog_id: [u8; CATALOG_ID_BYTES],
        domain: Domain,
        writer_id: Vec<u8>,
        seq: u64,
        prev_wal_hash: Digest,
        base_l1_epoch: u64,
        token: Token,
        secret_seed: &[u8; 32],
        filter_summary: Vec<u8>,
    ) -> Result<SignedSegment, CatalogError> {
        if self.entries.is_empty() {
            return Err(CatalogError::InvalidSegment {
                reason: "cannot flush an empty WAL micro-batch",
            });
        }
        let header = SegmentHeader {
            catalog_id,
            domain,
            writer_id,
            seq,
            prev_wal_hash,
            base_l1_epoch,
            delta_packs: dedup_delta_packs(&self.delta_packs),
            token,
            segment_merkle_root: GENESIS_HASH,
            filter_summary,
            signer: [0u8; ED25519_PUBLIC_KEY_LEN],
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        let seg = SignedSegment::sign(header, self.entries.clone(), secret_seed)?;
        seg.check_budget(budget)?;
        Ok(seg)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_authz::{Grant, Pattern, RootBlock, issue_token_ed25519};

    use super::*;

    fn make_writer_token(
        issuer_seed: &[u8; 32],
        holder_seed: &[u8; 32],
        domain: Domain,
        writer: &[u8],
        expiry: u64,
    ) -> (Vec<u8>, Token) {
        let issuer_sk = SigningKey::from_bytes(issuer_seed);
        let holder_sk = SigningKey::from_bytes(holder_seed);
        let root = RootBlock {
            subject: b"ci-builder".to_vec(),
            grants: vec![Grant {
                domain,
                pattern: Pattern::exact(wal_ref_path(writer)),
                verbs: vec![Verb::Commit],
            }],
            expiry,
            holder: holder_sk.verifying_key().to_bytes().to_vec(),
        };
        let Ok(token) = issue_token_ed25519(&issuer_sk, root) else {
            panic!("issue writer token");
        };
        (issuer_sk.verifying_key().to_bytes().to_vec(), token)
    }

    fn make_entry(key: &[u8], attested_at: u64) -> WalEntry {
        WalEntry {
            ns: b"nix".to_vec(),
            key: key.to_vec(),
            content_id: Digest::new([0x11; 32]),
            metadata: b"meta".to_vec(),
            attested_at,
            kind: EntryKind::Live,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_segment(
        catalog_id: [u8; 16],
        domain: Domain,
        writer: &[u8],
        seq: u64,
        prev_wal_hash: Digest,
        token: Token,
        holder_seed: &[u8; 32],
        entries: Vec<WalEntry>,
    ) -> SignedSegment {
        let header = SegmentHeader {
            catalog_id,
            domain,
            writer_id: writer.to_vec(),
            seq,
            prev_wal_hash,
            base_l1_epoch: 1,
            delta_packs: vec![(Digest::new([0x22; 32]), [0x33; NONCE_BYTES])],
            token,
            segment_merkle_root: GENESIS_HASH,
            filter_summary: vec![1, 2, 3],
            signer: [0u8; 32],
            signature: [0u8; 64],
        };
        let Ok(seg) = SignedSegment::sign(header, entries, holder_seed) else {
            panic!("sign segment");
        };
        seg
    }

    #[test]
    fn wal_key_roundtrip_and_strict_grammar() {
        let id = Digest::new([0xAB; 32]);
        let nonce = [0x01; NONCE_BYTES];
        let keys = vec![
            WalKey::Segment {
                domain: Domain::Public,
                writer: b"ci-1".to_vec(),
                seq: 1,
            },
            WalKey::DeltaPack {
                domain: Domain::Private(b"team-a".to_vec()),
                writer: b"builder".to_vec(),
                id,
                nonce,
            },
            WalKey::DeltaIndex {
                domain: Domain::Public,
                writer: b"builder".to_vec(),
                id,
                nonce,
            },
            WalKey::Probe {
                domain: Domain::Public,
                writer: b"builder".to_vec(),
                nonce,
            },
        ];

        for key in keys {
            let Ok(rendered) = key.render() else {
                panic!("render valid key");
            };
            assert_eq!(WalKey::parse(&rendered), Ok(key));
        }

        // Segment seq == 0 is invalid (reserved for empty watermark).
        assert!(WalKey::parse("public/wal/ci-1/00000000000000000000.wal").is_err());
        // Wildcard writer names are rejected.
        assert!(!valid_writer_name(b"*"));
        assert!(!valid_writer_name(b"**"));
        assert!(!valid_catalog_namespace(b"_manifest"));
        assert!(!valid_catalog_namespace(b"a\0b"));
        assert!(valid_catalog_namespace(b"nix"));

        // Segment keys sort lexicographically in numeric seq order.
        let Ok(k1) = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w".to_vec(),
            seq: 9,
        })
        .render() else {
            panic!("render k1");
        };
        let Ok(k2) = (WalKey::Segment {
            domain: Domain::Public,
            writer: b"w".to_vec(),
            seq: 10,
        })
        .render() else {
            panic!("render k2");
        };
        assert!(k1 < k2);
    }

    #[test]
    fn segment_sign_verify_encode_decode_and_pull_validation() {
        let catalog_id = [0x99; 16];
        let issuer_seed = [0x01; 32];
        let holder_seed = [0x02; 32];
        let (issuer_pk, token) =
            make_writer_token(&issuer_seed, &holder_seed, Domain::Public, b"w1", 2000);

        let seg = make_segment(
            catalog_id,
            Domain::Public,
            b"w1",
            1,
            GENESIS_HASH,
            token,
            &holder_seed,
            vec![make_entry(b"k1", 1000), make_entry(b"k2", 1005)],
        );

        assert_eq!(seg.verify_signature(), Ok(true));
        let Ok(pre_sig) = seg.header.signing_preimage() else {
            panic!("signing preimage");
        };
        let Ok(pre_id) = seg.hash_preimage() else {
            panic!("hash preimage");
        };
        assert_ne!(pre_sig, pre_id);

        let Ok(encoded) = seg.encode() else {
            panic!("encode segment");
        };
        let Ok(decoded) = SignedSegment::decode(&encoded, &PullBudget::standard()) else {
            panic!("decode segment");
        };
        assert_eq!(decoded, seg);

        // Valid at server_created_at = 1050 (within 300s skew and < expiry 2000).
        let pulled = PulledSegment {
            segment: decoded,
            key_seq: 1,
            server_created_at: 1050,
        };
        assert!(
            validate_pulled_segment(
                std::slice::from_ref(&issuer_pk),
                &PullBudget::standard(),
                &catalog_id,
                &Domain::Public,
                &pulled,
            )
            .is_ok()
        );

        // Cross-store replay fails.
        assert!(
            validate_pulled_segment(
                std::slice::from_ref(&issuer_pk),
                &PullBudget::standard(),
                &[0x88; 16],
                &Domain::Public,
                &pulled,
            )
            .is_err()
        );

        // Excessive forward clock skew fails.
        let skewed = PulledSegment {
            segment: seg.clone(),
            key_seq: 1,
            server_created_at: 500,
        };
        assert!(
            validate_pulled_segment(
                &[issuer_pk],
                &PullBudget::standard(),
                &catalog_id,
                &Domain::Public,
                &skewed,
            )
            .is_err()
        );

        // Symmetric effective_attested_at clamping.
        assert_eq!(effective_attested_at(u64::MAX, 1000), 1000);
        assert_eq!(effective_attested_at(0, 1000), 700);
        assert_eq!(effective_attested_at(950, 1000), 950);
    }

    #[test]
    fn scan_writer_chain_happy_gap_equivocation_broken_link_and_corrupt_slot() {
        let catalog_id = [0x10; 16];
        let issuer_seed = [0x01; 32];
        let holder_seed = [0x02; 32];
        let (_, token) = make_writer_token(&issuer_seed, &holder_seed, Domain::Public, b"w1", 5000);

        let seg1 = make_segment(
            catalog_id,
            Domain::Public,
            b"w1",
            1,
            GENESIS_HASH,
            token.clone(),
            &holder_seed,
            vec![make_entry(b"a", 1000)],
        );
        let Ok(h1) = seg1.segment_hash() else {
            panic!("h1");
        };
        let seg2 = make_segment(
            catalog_id,
            Domain::Public,
            b"w1",
            2,
            h1,
            token.clone(),
            &holder_seed,
            vec![make_entry(b"b", 1010)],
        );
        let Ok(h2) = seg2.segment_hash() else {
            panic!("h2");
        };

        let ps1 = PulledSegment {
            segment: seg1.clone(),
            key_seq: 1,
            server_created_at: 1005,
        };
        let ps2 = PulledSegment {
            segment: seg2.clone(),
            key_seq: 2,
            server_created_at: 1015,
        };

        // 1. Happy path (out-of-order input + duplicate copy deduplicated).
        let Ok(res) = scan_writer_chain(
            b"w1",
            &Watermark::empty(),
            &[ps2.clone(), ps1.clone(), ps1.clone()],
        ) else {
            panic!("scan happy");
        };
        match res {
            OverlayResult::Ok { entries, tip } => {
                assert_eq!(entries.len(), 2);
                assert_eq!(
                    tip,
                    Watermark {
                        seq: 2,
                        wal_hash: h2
                    }
                );
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // 2. Missing seq 1 -> GapDetected.
        let Ok(gap) = scan_writer_chain(b"w1", &Watermark::empty(), std::slice::from_ref(&ps2))
        else {
            panic!("scan gap");
        };
        assert_eq!(
            gap,
            OverlayResult::GapDetected {
                writer: b"w1".to_vec(),
                expected_seq: 1,
            }
        );

        // 3. Equivocation at seq 1 -> CorruptChain(Equivocation), NOT GapDetected.
        let seg1_fork = make_segment(
            catalog_id,
            Domain::Public,
            b"w1",
            1,
            GENESIS_HASH,
            token.clone(),
            &holder_seed,
            vec![make_entry(b"forked", 1000)],
        );
        let ps1_fork = PulledSegment {
            segment: seg1_fork,
            key_seq: 1,
            server_created_at: 1006,
        };
        let Ok(eqv) =
            scan_writer_chain(b"w1", &Watermark::empty(), &[ps1.clone(), ps1_fork.clone()])
        else {
            panic!("scan eqv");
        };
        assert_eq!(
            eqv,
            OverlayResult::CorruptChain {
                writer: b"w1".to_vec(),
                seq: 1,
                reason: ChainCorruption::Equivocation,
            }
        );

        // 4. Watermark-boundary equivocation at wm.seq = 1.
        let wm1 = Watermark {
            seq: 1,
            wal_hash: h1,
        };
        let Ok(wm_eqv) = scan_writer_chain(b"w1", &wm1, &[ps1_fork]) else {
            panic!("scan wm eqv");
        };
        assert_eq!(
            wm_eqv,
            OverlayResult::CorruptChain {
                writer: b"w1".to_vec(),
                seq: 1,
                reason: ChainCorruption::Equivocation,
            }
        );

        // 5. Broken prev_wal_hash -> CorruptChain(BrokenPrevHash).
        let seg2_bad_prev = make_segment(
            catalog_id,
            Domain::Public,
            b"w1",
            2,
            Digest::new([0xFF; 32]),
            token,
            &holder_seed,
            vec![make_entry(b"c", 1020)],
        );
        let ps2_bad = PulledSegment {
            segment: seg2_bad_prev,
            key_seq: 2,
            server_created_at: 1025,
        };
        let Ok(broken) = scan_writer_chain(b"w1", &wm1, &[ps2_bad]) else {
            panic!("scan broken");
        };
        assert_eq!(
            broken,
            OverlayResult::CorruptChain {
                writer: b"w1".to_vec(),
                seq: 2,
                reason: ChainCorruption::BrokenPrevHash,
            }
        );

        // 6. Corrupt slot at expected_seq is CorruptSegment, never GapDetected.
        let Ok(corrupt) = scan_writer_slots(
            b"w1",
            &Watermark::empty(),
            &[PulledSlot::Corrupt(1), PulledSlot::valid(ps2)],
        ) else {
            panic!("scan corrupt slot");
        };
        assert_eq!(
            corrupt,
            OverlayResult::CorruptChain {
                writer: b"w1".to_vec(),
                seq: 1,
                reason: ChainCorruption::CorruptSegment,
            }
        );
    }
}
