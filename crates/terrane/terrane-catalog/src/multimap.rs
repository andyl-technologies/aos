//! L1 labeled multimap records, canonical Prolly shard trees, manifests,
//! compaction leases, WAL-to-L1 overlays, and disaster-recovery restore
//! (`Terrane.Multimap.Core`, `Terrane.Multimap.Manifest`).
//!
//! # Wire layouts
//!
//! ```text
//! entry_value   = [contentId(32B), unsignedPayloadHash(32B), writerTokenId(32B),
//!                  bytes(metadata), [[bytes(k), bytes(v)], ...], uint(attestedAt),
//!                  uint(kind: 0|1)]
//! record        = [bytes(ns), bytes(key), bytes(variantId(32B)), entry_value]
//! zone_shard    = [bytes(minKey), bytes(maxKey), bytes(nodeId(32B))]
//! manifest      = [bytes(catalogId(16B)), domain, uint(seq), uint(prevSeq),
//!                  bytes(prevManifestHash(32B)), bytes(treeRoot(32B)),
//!                  bytes(packDirRoot(32B)), [[bytes(w), uint(seq), bytes(hash(32B))], ...],
//!                  bytes(recallRoot(32B)), bytes(hotcacheHash(32B)),
//!                  uint(compactorEpoch), uint(createdAt)]
//! compact_lease = [bytes(store(16B)), text(holder), uint(epoch), uint(expiresAt), uint(margin)]
//! ```

use std::collections::BTreeMap;

use terrane_authz::token::{domain_from_cbor, domain_to_cbor};
use terrane_authz::{RootBlock, TokenSignatureScheme};
use terrane_cbor::{CborValue, Decoder, Encoder, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey, valid_catalog_namespace, valid_writer_name};
use terrane_format::records::STORE_UUID_LEN;

use crate::error::CatalogError;
use crate::wal::{
    AttributedEntry, CborHashWriter, EntryKind, GENESIS_HASH, Watermark,
    compute_unsigned_payload_hash, compute_variant_id, digest_from_cbor, domain_hash, map_cbor_err,
    read_digest_cbor, read_domain_cbor, write_domain_cbor,
};

/// Domain-separation prefix for external multimap shard digests.
pub const SHARD_DOMAIN: &[u8] = b"terrane-shard-v1";

/// Domain-separation prefix for Prolly boundary hashing (`Terrane.Prolly`).
pub const PROLLY_BOUNDARY_DOMAIN: &[u8] = b"terrane-boundary-v1";

/// Domain-separation prefix for multimap Prolly inner nodes.
pub const MULTIMAP_INNER_DOMAIN: &[u8] = b"terrane-multimap-inner-v1";

/// Domain-separation prefix for multimap Prolly root nodes.
pub const MULTIMAP_ROOT_DOMAIN: &[u8] = b"terrane-multimap-root-v1";

/// Domain-separation prefix for manifest digests (`Terrane.Multimap.manifestDomain`).
pub const MANIFEST_DOMAIN: &[u8] = b"terrane-catalog-manifest-v1";

/// Prolly chunk size cap for multimap shards (`multimapProfile.limit`).
pub const MULTIMAP_SHARD_LIMIT: usize = 256;

/// Natural Prolly levels for multimap inner-tree stacking (`multimapProfile.naturalLevels`).
pub const MULTIMAP_NATURAL_LEVELS: u8 = 8;

/// Boundary threshold (`2^26 = 67_108_864`, 1-in-64 fanout cut probability).
pub const MULTIMAP_BOUNDARY_THRESHOLD: u32 = 67_108_864;

/// Composite primary key `(ns, key, variant_id)` of one multimap record
/// (`Terrane.Multimap.RecordKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordKey {
    /// Catalog namespace (must satisfy [`valid_catalog_namespace`]).
    pub ns: Vec<u8>,
    /// Namespace-scoped key (must not contain `0x00`).
    pub key: Vec<u8>,
    /// Deterministic 32-byte variant identifier.
    pub variant_id: Digest,
}

impl RecordKey {
    /// Returns whether `ns` is a valid catalog namespace and `key` contains no NUL byte.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_catalog_namespace(&self.ns) && !self.key.contains(&0x00)
    }

    /// Canonical primary key byte encoding
    /// `b"entries" ++ [0x00] ++ ns ++ [0x00] ++ key ++ [0x00] ++ variant_id`
    /// used for deterministic Prolly chunking (`Terrane.Multimap.primaryKeyBytes`).
    #[must_use]
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.ns.len() + 1 + self.key.len() + 1 + 32);
        out.extend_from_slice(b"entries");
        out.push(0x00);
        out.extend_from_slice(&self.ns);
        out.push(0x00);
        out.extend_from_slice(&self.key);
        out.push(0x00);
        out.extend_from_slice(self.variant_id.as_bytes());
        out
    }
}

/// Builds the composite key `ns ++ [0x00] ++ key` used for Bloom hashing and
/// zone-map bounds (`Terrane.Multimap.compositeKey`).
#[must_use]
pub fn composite_key(ns: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ns.len() + 1 + key.len());
    out.extend_from_slice(ns);
    out.push(0x00);
    out.extend_from_slice(key);
    out
}

/// Sorts and deduplicates `(key, value)` label pairs in strictly ascending
/// unsigned byte order (`Terrane.Multimap.sortLabels`).
#[must_use]
pub fn sort_labels(labels: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = labels.to_vec();
    out.sort();
    out.dedup();
    out
}

/// Value payload of one `(ns, key, variant_id)` multimap record
/// (`Terrane.Multimap.EntryValue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryValue {
    /// Content-addressed payload digest.
    pub content_id: Digest,
    /// Signature-free, timestamp-free unsigned payload hash for recalls.
    pub unsigned_payload_hash: Digest,
    /// Writer token identifier (`Token::id_blake3`).
    pub writer_token_id: Digest,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
    /// Issuer-signed `origin.*` claims from the writer token's root block.
    pub origin_claims: Vec<(Vec<u8>, Vec<u8>)>,
    /// Bounded attestation timestamp (`effective_attested_at`).
    pub attested_at: u64,
    /// Live mapping or tombstone.
    pub kind: EntryKind,
}

impl EntryValue {
    /// Converts this entry value into its canonical 7-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let labels = self
            .origin_claims
            .iter()
            .map(|(k, v)| {
                CborValue::Array(vec![
                    CborValue::Bytes(k.clone()),
                    CborValue::Bytes(v.clone()),
                ])
            })
            .collect();
        CborValue::Array(vec![
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.unsigned_payload_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.writer_token_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Array(labels),
            CborValue::Uint(self.attested_at),
            CborValue::Uint(self.kind.tag()),
        ])
    }

    /// Decodes an [`EntryValue`] from its canonical 7-item [`CborValue`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] or [`CatalogError::MalformedValue`]
    /// on malformed input.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "entry_value",
        })?;
        if items.len() != 7 {
            return Err(CatalogError::InvalidLayout {
                kind: "entry_value",
            });
        }
        let content_id = digest_from_cbor(&items[0], "entry_value")?;
        let unsigned_payload_hash = digest_from_cbor(&items[1], "entry_value")?;
        let writer_token_id = digest_from_cbor(&items[2], "entry_value")?;
        let metadata = items[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "entry_value",
            })?
            .to_vec();
        let raw_labels = items[4].as_array().ok_or(CatalogError::InvalidLayout {
            kind: "entry_value",
        })?;
        let mut origin_claims = Vec::with_capacity(raw_labels.len());
        for pair in raw_labels {
            let pair_items = pair.as_array().ok_or(CatalogError::InvalidLayout {
                kind: "entry_value.label",
            })?;
            if pair_items.len() != 2 {
                return Err(CatalogError::InvalidLayout {
                    kind: "entry_value.label",
                });
            }
            let k = pair_items[0]
                .as_bytes()
                .ok_or(CatalogError::InvalidLayout {
                    kind: "entry_value.label",
                })?
                .to_vec();
            let v = pair_items[1]
                .as_bytes()
                .ok_or(CatalogError::InvalidLayout {
                    kind: "entry_value.label",
                })?
                .to_vec();
            if k.contains(&0x00) || v.contains(&0x00) {
                return Err(CatalogError::MalformedValue {
                    kind: "entry_value.label",
                });
            }
            origin_claims.push((k, v));
        }
        let attested_at = items[5].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "entry_value",
        })?;
        let kind_tag = items[6].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "entry_value",
        })?;
        let kind = EntryKind::from_tag(kind_tag).ok_or(CatalogError::InvalidLayout {
            kind: "entry_value",
        })?;

        Ok(Self {
            content_id,
            unsigned_payload_hash,
            writer_token_id,
            metadata,
            origin_claims,
            attested_at,
            kind,
        })
    }

    /// Encodes this value into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let mut enc = Encoder::with_capacity(
            128 + self.metadata.len() + self.origin_claims.len().saturating_mul(32),
        );
        write_entry_value_cbor(&mut enc, self);
        Ok(enc.into_bytes())
    }

    /// Decodes an [`EntryValue`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let val = read_entry_value_cbor(&mut dec)?;
        dec.finish().map_err(|e| map_cbor_err(e, "entry_value"))?;
        Ok(val)
    }
}

pub(crate) fn write_entry_value_cbor(enc: &mut Encoder, val: &EntryValue) {
    enc.write_array_header(7);
    enc.write_bytes(val.content_id.as_bytes());
    enc.write_bytes(val.unsigned_payload_hash.as_bytes());
    enc.write_bytes(val.writer_token_id.as_bytes());
    enc.write_bytes(&val.metadata);
    enc.write_array_header(val.origin_claims.len() as u64);
    for (k, v) in &val.origin_claims {
        enc.write_array_header(2);
        enc.write_bytes(k);
        enc.write_bytes(v);
    }
    enc.write_uint(val.attested_at);
    enc.write_uint(val.kind.tag());
}

pub(crate) fn read_entry_value_cbor(dec: &mut Decoder<'_>) -> Result<EntryValue, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "entry_value"))?;
    if len != 7 {
        return Err(CatalogError::InvalidLayout {
            kind: "entry_value",
        });
    }
    let content_id = read_digest_cbor(dec, "entry_value")?;
    let unsigned_payload_hash = read_digest_cbor(dec, "entry_value")?;
    let writer_token_id = read_digest_cbor(dec, "entry_value")?;
    let metadata = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "entry_value"))?
        .to_vec();
    let label_count = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "entry_value"))?;
    let mut origin_claims = Vec::with_capacity(label_count.min(256));
    for _ in 0..label_count {
        let pair_len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "entry_value.label"))?;
        if pair_len != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "entry_value.label",
            });
        }
        let k = dec
            .read_bytes_borrowed()
            .map_err(|e| map_cbor_err(e, "entry_value.label"))?;
        let v = dec
            .read_bytes_borrowed()
            .map_err(|e| map_cbor_err(e, "entry_value.label"))?;
        if k.contains(&0x00) || v.contains(&0x00) {
            return Err(CatalogError::MalformedValue {
                kind: "entry_value.label",
            });
        }
        origin_claims.push((k.to_vec(), v.to_vec()));
    }
    let attested_at = dec
        .read_uint()
        .map_err(|e| map_cbor_err(e, "entry_value"))?;
    let kind_tag = dec
        .read_uint()
        .map_err(|e| map_cbor_err(e, "entry_value"))?;
    let kind = EntryKind::from_tag(kind_tag).ok_or(CatalogError::InvalidLayout {
        kind: "entry_value",
    })?;
    Ok(EntryValue {
        content_id,
        unsigned_payload_hash,
        writer_token_id,
        metadata,
        origin_claims,
        attested_at,
        kind,
    })
}

pub(crate) fn write_record_cbor(enc: &mut Encoder, rec: &Record) {
    enc.write_array_header(4);
    enc.write_bytes(&rec.rkey.ns);
    enc.write_bytes(&rec.rkey.key);
    enc.write_bytes(rec.rkey.variant_id.as_bytes());
    write_entry_value_cbor(enc, &rec.val);
}

pub(crate) fn read_record_cbor(dec: &mut Decoder<'_>) -> Result<Record, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "record"))?;
    if len != 4 {
        return Err(CatalogError::InvalidLayout { kind: "record" });
    }
    let ns = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "record"))?;
    let key = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "record"))?;
    if !valid_catalog_namespace(ns) || key.contains(&0x00) {
        return Err(CatalogError::MalformedValue { kind: "record" });
    }
    let variant_id = read_digest_cbor(dec, "record")?;
    let val = read_entry_value_cbor(dec)?;
    Ok(Record {
        rkey: RecordKey {
            ns: ns.to_vec(),
            key: key.to_vec(),
            variant_id,
        },
        val,
    })
}

/// Deterministic, associative, commutative, idempotent join on [`EntryValue`]s
/// sharing the same [`RecordKey`] (`Terrane.Multimap.mergeValue`).
///
/// Prefers the newer `attested_at`; on equal `attested_at`, breaks ties
/// deterministically by canonical CBOR encoding order (and merges sorted
/// `origin_claims` union when identical).
#[must_use]
pub fn merge_value(a: &EntryValue, b: &EntryValue) -> EntryValue {
    if a == b {
        return a.clone();
    }
    if a.attested_at > b.attested_at {
        return a.clone();
    }
    if b.attested_at > a.attested_at {
        return b.clone();
    }
    let ea = a.encode().unwrap_or_default();
    let eb = b.encode().unwrap_or_default();
    if ea <= eb { a.clone() } else { b.clone() }
}

/// One record in the labeled multimap (`Terrane.Multimap.Record`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Composite primary key `(ns, key, variant_id)`.
    pub rkey: RecordKey,
    /// Associated variant value.
    pub val: EntryValue,
}

impl Record {
    /// Converts this record into its canonical 4-item [`CborValue`] (`recordLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.rkey.ns.clone()),
            CborValue::Bytes(self.rkey.key.clone()),
            CborValue::Bytes(self.rkey.variant_id.as_bytes().to_vec()),
            self.val.to_cbor(),
        ])
    }

    /// Decodes a [`Record`] from its canonical 4-item [`CborValue`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if the CBOR shape or key invariants are invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "record" })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidLayout { kind: "record" });
        }
        let ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "record" })?
            .to_vec();
        let key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "record" })?
            .to_vec();
        if !valid_catalog_namespace(&ns) || key.contains(&0x00) {
            return Err(CatalogError::MalformedValue { kind: "record" });
        }
        let variant_id = digest_from_cbor(&items[2], "record")?;
        let val = EntryValue::from_cbor(&items[3])?;
        Ok(Self {
            rkey: RecordKey {
                ns,
                key,
                variant_id,
            },
            val,
        })
    }

    /// Encodes this record into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let mut enc = Encoder::with_capacity(
            160 + self.rkey.ns.len()
                + self.rkey.key.len()
                + self.val.metadata.len()
                + self.val.origin_claims.len().saturating_mul(32),
        );
        write_record_cbor(&mut enc, self);
        Ok(enc.into_bytes())
    }

    /// Decodes a [`Record`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let rec = read_record_cbor(&mut dec)?;
        dec.finish().map_err(|e| map_cbor_err(e, "record"))?;
        Ok(rec)
    }

    /// Returns whether this record satisfies all `recordLayout` invariants
    /// (`Terrane.Multimap.recordValid`) without allocating a CBOR round-trip.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.rkey.is_valid()
            && self
                .val
                .origin_claims
                .iter()
                .all(|(k, v)| !k.contains(&0x00) && !v.contains(&0x00))
    }
}

/// Encodes an external multimap shard (`&[Record]`) into canonical CBOR bytes (`encodeShard`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn encode_shard(records: &[Record]) -> Result<Vec<u8>, CatalogError> {
    let estimated: usize = 8 + records
        .iter()
        .map(|r| {
            160 + r.rkey.ns.len()
                + r.rkey.key.len()
                + r.val.metadata.len()
                + r.val.origin_claims.len().saturating_mul(32)
        })
        .sum::<usize>();
    let mut enc = Encoder::with_capacity(estimated);
    enc.write_array_header(records.len() as u64);
    for rec in records {
        write_record_cbor(&mut enc, rec);
    }
    Ok(enc.into_bytes())
}

/// Decodes an external multimap shard (`Vec<Record>`) from canonical CBOR bytes (`decodeShard`).
///
/// # Errors
///
/// Returns [`CatalogError`] on invalid CBOR or record layout.
pub fn decode_shard(bytes: &[u8]) -> Result<Vec<Record>, CatalogError> {
    let mut dec = Decoder::new(bytes);
    let count = dec.read_array_len().map_err(|e| map_cbor_err(e, "shard"))?;
    let mut records = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        records.push(read_record_cbor(&mut dec)?);
    }
    dec.finish().map_err(|e| map_cbor_err(e, "shard"))?;
    Ok(records)
}

fn hash_record_cbor(hw: &mut CborHashWriter, rec: &Record) {
    hw.write_array_header(4);
    hw.write_bytes(&rec.rkey.ns);
    hw.write_bytes(&rec.rkey.key);
    hw.write_bytes(rec.rkey.variant_id.as_bytes());
    hw.write_array_header(7);
    hw.write_bytes(rec.val.content_id.as_bytes());
    hw.write_bytes(rec.val.unsigned_payload_hash.as_bytes());
    hw.write_bytes(rec.val.writer_token_id.as_bytes());
    hw.write_bytes(&rec.val.metadata);
    hw.write_array_header(rec.val.origin_claims.len() as u64);
    for (k, v) in &rec.val.origin_claims {
        hw.write_array_header(2);
        hw.write_bytes(k);
        hw.write_bytes(v);
    }
    hw.write_uint(rec.val.attested_at);
    hw.write_uint(rec.val.kind.tag());
}

/// Computes the content-addressed BLAKE3 digest of an external multimap shard
/// (`Terrane.Multimap.shardDigest`) by streaming CBOR directly into BLAKE3
/// with zero heap allocations.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn shard_digest(records: &[Record]) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(SHARD_DOMAIN);
    hw.write_array_header(records.len() as u64);
    for rec in records {
        hash_record_cbor(&mut hw, rec);
    }
    Ok(hw.finalize())
}

/// Returns whether every record in `records` satisfies [`Record::is_valid`]
/// (`Terrane.Multimap.isValid`).
#[must_use]
pub fn is_valid_multimap(records: &[Record]) -> bool {
    records.iter().all(Record::is_valid)
}

/// Returns whether `records` is strictly sorted by [`RecordKey`] with no
/// duplicate keys (`Terrane.Multimap.Canonical`).
#[must_use]
pub fn is_canonical(records: &[Record]) -> bool {
    records.windows(2).all(|w| w[0].rkey < w[1].rkey)
}

/// Merges two canonical (strictly sorted by `rkey`) record slices into one
/// canonical `Vec<Record>`, joining equal keys with [`merge_value`]
/// (`Terrane.Multimap.merge`).
#[must_use]
pub fn merge_records(a: &[Record], b: &[Record]) -> Vec<Record> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].rkey.cmp(&b[j].rkey) {
            std::cmp::Ordering::Less => {
                out.push(a[i].clone());
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j].clone());
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(Record {
                    rkey: a[i].rkey.clone(),
                    val: merge_value(&a[i].val, &b[j].val),
                });
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// Canonicalizes an arbitrary list of records by sorting on `rkey` and joining
/// duplicates with [`merge_value`] (`Terrane.Multimap.normalize`).
#[must_use]
pub fn normalize_records(records: &[Record]) -> Vec<Record> {
    let mut sorted = records.to_vec();
    sorted.sort_by(|a, b| a.rkey.cmp(&b.rkey));
    let mut out: Vec<Record> = Vec::with_capacity(sorted.len());
    for rec in sorted {
        if let Some(last) = out.last_mut()
            && last.rkey == rec.rkey
        {
            last.val = merge_value(&last.val, &rec.val);
            continue;
        }
        out.push(rec);
    }
    out
}

/// Looks up all records in `records` matching `(ns, key)`, preserving order
/// (`Terrane.Multimap.lookup`).
#[must_use]
pub fn lookup_records(records: &[Record], ns: &[u8], key: &[u8]) -> Vec<Record> {
    if is_canonical(records) {
        return lookup_records_sorted(records, ns, key);
    }
    records
        .iter()
        .filter(|r| r.rkey.ns == ns && r.rkey.key == key)
        .cloned()
        .collect()
}

/// Binary-searches a canonical (sorted by [`RecordKey`]) slice for all records
/// matching `(ns, key)` in `O(log N + K)` time, falling back to linear scan if
/// `records` is not monotonically sorted so callers still observe exact
/// `is_canonical` failure semantics on malformed shards.
#[must_use]
pub fn lookup_records_sorted(records: &[Record], ns: &[u8], key: &[u8]) -> Vec<Record> {
    if !records.windows(2).all(|w| w[0].rkey <= w[1].rkey) {
        return records
            .iter()
            .filter(|r| r.rkey.ns == ns && r.rkey.key == key)
            .cloned()
            .collect();
    }
    let start =
        records.partition_point(|r| (r.rkey.ns.as_slice(), r.rkey.key.as_slice()) < (ns, key));
    let mut out = Vec::new();
    for rec in &records[start..] {
        if rec.rkey.ns.as_slice() != ns || rec.rkey.key.as_slice() != key {
            break;
        }
        out.push(rec.clone());
    }
    out
}

/// Scans all records in `records` matching `ns` whose `key` starts with
/// `key_prefix`, preserving canonical order (`Terrane.Multimap.prefixScan`).
#[must_use]
pub fn prefix_scan(records: &[Record], ns: &[u8], key_prefix: &[u8]) -> Vec<Record> {
    if is_canonical(records) {
        return prefix_scan_sorted(records, ns, key_prefix);
    }
    records
        .iter()
        .filter(|r| r.rkey.ns == ns && r.rkey.key.starts_with(key_prefix))
        .cloned()
        .collect()
}

/// Binary-searches a sorted slice for all records matching `ns` whose `key`
/// starts with `key_prefix` in `O(log N + K)` time.
#[must_use]
pub fn prefix_scan_sorted(records: &[Record], ns: &[u8], key_prefix: &[u8]) -> Vec<Record> {
    if !records.windows(2).all(|w| w[0].rkey <= w[1].rkey) {
        return records
            .iter()
            .filter(|r| r.rkey.ns == ns && r.rkey.key.starts_with(key_prefix))
            .cloned()
            .collect();
    }
    let start = records
        .partition_point(|r| (r.rkey.ns.as_slice(), r.rkey.key.as_slice()) < (ns, key_prefix));
    let mut out = Vec::new();
    for rec in &records[start..] {
        if rec.rkey.ns.as_slice() != ns || !rec.rkey.key.starts_with(key_prefix) {
            break;
        }
        out.push(rec.clone());
    }
    out
}

/// Prolly chunk boundary predicate (`Terrane.Prolly.boundary` / `multimapProfile.ends`):
/// `u32::from_le_bytes(BLAKE3("terrane-boundary-v1\0" || [level] || name)[..4]) < 67_108_864`.
#[must_use]
pub fn prolly_boundary(level: u8, name: &[u8]) -> bool {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PROLLY_BOUNDARY_DOMAIN);
    hasher.update(&[0x00, level]);
    hasher.update(name);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let val = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    val < MULTIMAP_BOUNDARY_THRESHOLD
}

/// Computes [`prolly_boundary`] for a [`RecordKey`] without allocating an
/// intermediate `encode_bytes()` vector
/// (`"entries\0" || ns || 0x00 || key || 0x00 || variant_id`).
#[must_use]
pub fn prolly_boundary_record_key(level: u8, rkey: &RecordKey) -> bool {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PROLLY_BOUNDARY_DOMAIN);
    hasher.update(&[0x00, level]);
    hasher.update(b"entries");
    hasher.update(&[0x00]);
    hasher.update(&rkey.ns);
    hasher.update(&[0x00]);
    hasher.update(&rkey.key);
    hasher.update(&[0x00]);
    hasher.update(rkey.variant_id.as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let val = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    val < MULTIMAP_BOUNDARY_THRESHOLD
}

/// Deterministic Prolly chunking (`Terrane.Prolly.cut`): splits `items` into
/// non-empty chunks of at most `limit` items, closing a chunk whenever `ends(item)`
/// is true or the chunk reaches `limit`.
#[must_use]
pub fn prolly_cut<T: Clone, F>(limit: usize, mut ends: F, items: &[T]) -> Vec<Vec<T>>
where
    F: FnMut(&T) -> bool,
{
    let cap = limit.max(1);
    let mut chunks = Vec::new();
    let mut cur = Vec::new();
    for item in items {
        let should_cut = ends(item);
        cur.push(item.clone());
        if should_cut || cur.len() >= cap {
            chunks.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

/// Compact zone-map metadata stored inside `Hotcache` and committed by
/// [`shard_tree_root`] (`Terrane.Multimap.ZoneShardMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneShardMeta {
    /// Minimum `composite_key(ns, key)` present in this shard.
    pub min_key: Vec<u8>,
    /// Maximum `composite_key(ns, key)` present in this shard.
    pub max_key: Vec<u8>,
    /// Content-addressed [`shard_digest`] of this shard.
    pub node_id: Digest,
}

impl ZoneShardMeta {
    /// Returns whether `k` lies within `[min_key, max_key]` lexicographically.
    #[must_use]
    pub fn contains(&self, k: &[u8]) -> bool {
        k >= self.min_key.as_slice() && k <= self.max_key.as_slice()
    }

    /// Returns whether `min_key <= max_key`.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.min_key <= self.max_key
    }

    /// Converts this zone metadata into its canonical 3-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.min_key.clone()),
            CborValue::Bytes(self.max_key.clone()),
            CborValue::Bytes(self.node_id.as_bytes().to_vec()),
        ])
    }

    /// Decodes a [`ZoneShardMeta`] from canonical 3-item CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on malformed input.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "zone_shard_meta",
        })?;
        if items.len() != 3 {
            return Err(CatalogError::InvalidLayout {
                kind: "zone_shard_meta",
            });
        }
        let min_key = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "zone_shard_meta",
            })?
            .to_vec();
        let max_key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "zone_shard_meta",
            })?
            .to_vec();
        let node_id = digest_from_cbor(&items[2], "zone_shard_meta")?;
        Ok(Self {
            min_key,
            max_key,
            node_id,
        })
    }
}

/// Returns whether a list of [`ZoneShardMeta`] has well-formed, monotonically
/// ordered intervals (`a.max_key <= b.min_key`) (`Terrane.Multimap.shardsOrdered`).
#[must_use]
pub fn shards_ordered(shards: &[ZoneShardMeta]) -> bool {
    if !shards.iter().all(ZoneShardMeta::is_well_formed) {
        return false;
    }
    shards.windows(2).all(|w| w[0].max_key <= w[1].min_key)
}

pub(crate) fn write_zone_shard_meta_cbor(enc: &mut Encoder, meta: &ZoneShardMeta) {
    enc.write_array_header(3);
    enc.write_bytes(&meta.min_key);
    enc.write_bytes(&meta.max_key);
    enc.write_bytes(meta.node_id.as_bytes());
}

pub(crate) fn read_zone_shard_meta_cbor(
    dec: &mut Decoder<'_>,
) -> Result<ZoneShardMeta, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "zone_shard_meta"))?;
    if len != 3 {
        return Err(CatalogError::InvalidLayout {
            kind: "zone_shard_meta",
        });
    }
    let min_key = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "zone_shard_meta"))?
        .to_vec();
    let max_key = dec
        .read_bytes_borrowed()
        .map_err(|e| map_cbor_err(e, "zone_shard_meta"))?
        .to_vec();
    let node_id = read_digest_cbor(dec, "zone_shard_meta")?;
    Ok(ZoneShardMeta {
        min_key,
        max_key,
        node_id,
    })
}

/// Splits a canonical `records` slice into Prolly leaf shards, pairing each
/// chunk with its [`ZoneShardMeta`] (`Terrane.Multimap.prollyLeafShards`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if shard digest computation fails.
pub fn prolly_leaf_shards(
    records: &[Record],
) -> Result<Vec<(ZoneShardMeta, Vec<Record>)>, CatalogError> {
    let cap = MULTIMAP_SHARD_LIMIT.max(1);
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < records.len() {
        let mut end = start;
        while end < records.len() {
            let should_cut = prolly_boundary_record_key(0, &records[end].rkey);
            end += 1;
            if should_cut || (end - start) >= cap {
                break;
            }
        }
        let slice = &records[start..end];
        let mut min_idx = 0usize;
        let mut max_idx = 0usize;
        for (i, rec) in slice.iter().enumerate().skip(1) {
            let k = (rec.rkey.ns.as_slice(), rec.rkey.key.as_slice());
            let cur_min = (
                slice[min_idx].rkey.ns.as_slice(),
                slice[min_idx].rkey.key.as_slice(),
            );
            if k < cur_min {
                min_idx = i;
            }
            let cur_max = (
                slice[max_idx].rkey.ns.as_slice(),
                slice[max_idx].rkey.key.as_slice(),
            );
            if k > cur_max {
                max_idx = i;
            }
        }
        let min_key = composite_key(&slice[min_idx].rkey.ns, &slice[min_idx].rkey.key);
        let max_key = if max_idx == min_idx {
            min_key.clone()
        } else {
            composite_key(&slice[max_idx].rkey.ns, &slice[max_idx].rkey.key)
        };
        let node_id = shard_digest(slice)?;
        out.push((
            ZoneShardMeta {
                min_key,
                max_key,
                node_id,
            },
            slice.to_vec(),
        ));
        start = end;
    }
    Ok(out)
}

fn hash_shard_level1(domain: &[u8], shards: &[ZoneShardMeta]) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(domain);
    hw.write_array_header(2);
    hw.write_uint(1);
    hw.write_array_header(shards.len() as u64);
    for shard in shards {
        hw.write_array_header(3);
        hw.write_bytes(&shard.min_key);
        hw.write_bytes(&shard.max_key);
        hw.write_bytes(shard.node_id.as_bytes());
    }
    Ok(hw.finalize())
}

fn hash_shard_inner(
    domain: &[u8],
    level: u64,
    children: &[(Vec<u8>, Digest)],
) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(domain);
    hw.write_array_header(2);
    hw.write_uint(level);
    hw.write_array_header(children.len() as u64);
    for (k, d) in children {
        hw.write_array_header(2);
        hw.write_bytes(k);
        hw.write_bytes(d.as_bytes());
    }
    Ok(hw.finalize())
}

fn prolly_cut_ranges<T, F>(limit: usize, mut ends: F, items: &[T]) -> Vec<(usize, usize)>
where
    F: FnMut(&T) -> bool,
{
    let cap = limit.max(1);
    let mut ranges = Vec::with_capacity((items.len() / 32).max(1));
    let mut start = 0usize;
    while start < items.len() {
        let mut end = start;
        while end < items.len() {
            let should_cut = ends(&items[end]);
            end += 1;
            if should_cut || (end - start) >= cap {
                break;
            }
        }
        ranges.push((start, end));
        start = end;
    }
    ranges
}

/// Computes the canonical Prolly Merkle root over a list of [`ZoneShardMeta`]
/// (`Terrane.Multimap.shardTreeRoot`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn shard_tree_root(shards: &[ZoneShardMeta]) -> Result<Digest, CatalogError> {
    if shards.is_empty() {
        let mut hw = CborHashWriter::new(MULTIMAP_ROOT_DOMAIN);
        hw.write_array_header(2);
        hw.write_uint(0);
        hw.write_array_header(0);
        return Ok(hw.finalize());
    }

    // Level 1: group leaf shards into level-1 summary nodes without cloning
    // `ZoneShardMeta` items.
    let leaf_ranges = prolly_cut_ranges(
        MULTIMAP_SHARD_LIMIT,
        |z: &ZoneShardMeta| prolly_boundary(1, &z.max_key),
        shards,
    );
    if leaf_ranges.len() == 1 {
        let (s, e) = leaf_ranges[0];
        return hash_shard_level1(MULTIMAP_ROOT_DOMAIN, &shards[s..e]);
    }

    let mut cur_nodes: Vec<(Vec<u8>, Digest)> = Vec::with_capacity(leaf_ranges.len());
    for &(s, e) in &leaf_ranges {
        let chunk = &shards[s..e];
        if let Some(last) = chunk.last() {
            let digest = hash_shard_level1(MULTIMAP_INNER_DOMAIN, chunk)?;
            cur_nodes.push((last.max_key.clone(), digest));
        }
    }

    let mut level: u64 = 2;
    let max_steps = usize::from(MULTIMAP_NATURAL_LEVELS) + shards.len().min(128);
    for _ in 0..max_steps {
        if cur_nodes.len() <= 1 {
            break;
        }
        let level_u8 = u8::try_from(level).unwrap_or(u8::MAX);
        let ranges = prolly_cut_ranges(
            MULTIMAP_SHARD_LIMIT,
            |node: &(Vec<u8>, Digest)| {
                if level < u64::from(MULTIMAP_NATURAL_LEVELS) {
                    prolly_boundary(level_u8, &node.0)
                } else {
                    false
                }
            },
            &cur_nodes,
        );
        if ranges.len() == 1 {
            let (s, e) = ranges[0];
            return hash_shard_inner(MULTIMAP_ROOT_DOMAIN, level, &cur_nodes[s..e]);
        }
        let mut next_nodes = Vec::with_capacity(ranges.len());
        for &(s, e) in &ranges {
            let chunk = &cur_nodes[s..e];
            if let Some(last) = chunk.last() {
                let digest = hash_shard_inner(MULTIMAP_INNER_DOMAIN, level, chunk)?;
                next_nodes.push((last.0.clone(), digest));
            }
        }
        cur_nodes = next_nodes;
        level = level.saturating_add(1);
    }

    // Fallback single root wrap if fuel exhausted with > 1 node (matches Lean).
    if cur_nodes.len() == 1 {
        Ok(cur_nodes[0].1)
    } else {
        hash_shard_inner(MULTIMAP_ROOT_DOMAIN, level, &cur_nodes)
    }
}

/// Computes the canonical Prolly multimap root over `records`
/// (`Terrane.Multimap.multimapRoot`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn multimap_root(records: &[Record]) -> Result<Digest, CatalogError> {
    let pairs = prolly_leaf_shards(records)?;
    let metas: Vec<ZoneShardMeta> = pairs.into_iter().map(|(m, _)| m).collect();
    shard_tree_root(&metas)
}

/// Returns whether a manifest's `(seq, prev_seq, prev_manifest_hash)` link is
/// well-formed (`Terrane.Multimap.manifestPrevLinkValid`).
#[must_use]
pub fn manifest_prev_link_valid(seq: u64, prev_seq: u64, prev_manifest_hash: Digest) -> bool {
    if seq == 1 {
        prev_seq == 0 && prev_manifest_hash == GENESIS_HASH
    } else {
        prev_seq > 0 && prev_seq < seq
    }
}

/// Returns whether `watermarks` is strictly sorted by writer name (`Terrane.Multimap.watermarksSorted`).
#[must_use]
pub fn watermarks_sorted(watermarks: &[(Vec<u8>, Watermark)]) -> bool {
    watermarks.windows(2).all(|w| w[0].0 < w[1].0)
}

/// Immutable numbered L1 catalog manifest (`Terrane.Multimap.Manifest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// 16-byte store catalog identity from `STORE`.
    pub catalog_id: Vec<u8>,
    /// Disclosure domain owning this catalog.
    pub domain: Domain,
    /// Strictly positive monotonic manifest sequence number.
    pub seq: u64,
    /// Previous manifest sequence number (`0` for `seq == 1`).
    pub prev_seq: u64,
    /// Hash of the previous manifest (`GENESIS_HASH` for `seq == 1`).
    pub prev_manifest_hash: Digest,
    /// Prolly Merkle root over the L1 multimap shards.
    pub tree_root: Digest,
    /// Prolly Merkle root over the L1 pack directory shards.
    pub pack_dir_root: Digest,
    /// Strictly ascending `(writer_id, Watermark)` table.
    pub watermarks: Vec<(Vec<u8>, Watermark)>,
    /// Merkle root over the effective recall set at compaction time.
    pub recall_root: Digest,
    /// Digest of the companion `Hotcache` (`hotcache_digest`).
    pub hotcache_hash: Digest,
    /// Compactor fencing lease epoch that produced this manifest.
    pub compactor_epoch: u64,
    /// Creation timestamp (seconds since Unix epoch).
    pub created_at: u64,
}

impl Manifest {
    /// Looks up the compacted watermark for `writer`, defaulting to [`Watermark::EMPTY`].
    #[must_use]
    pub fn watermark_of(&self, writer: &[u8]) -> Watermark {
        self.watermarks
            .iter()
            .find(|(w, _)| w.as_slice() == writer)
            .map_or(Watermark::EMPTY, |(_, wm)| *wm)
    }

    /// Returns whether this manifest satisfies all structural invariants
    /// (`Terrane.Multimap.Manifest.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.catalog_id.len() == STORE_UUID_LEN
            && self.domain.is_valid()
            && self.seq > 0
            && self.compactor_epoch > 0
            && manifest_prev_link_valid(self.seq, self.prev_seq, self.prev_manifest_hash)
            && watermarks_sorted(&self.watermarks)
            && self
                .watermarks
                .iter()
                .all(|(w, wm)| valid_writer_name(w) && (wm.seq != 0 || wm.wal_hash == GENESIS_HASH))
    }

    /// Converts this manifest into its canonical 12-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let wms = self
            .watermarks
            .iter()
            .map(|(w, wm)| {
                CborValue::Array(vec![
                    CborValue::Bytes(w.clone()),
                    CborValue::Uint(wm.seq),
                    CborValue::Bytes(wm.wal_hash.as_bytes().to_vec()),
                ])
            })
            .collect();
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.clone()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.seq),
            CborValue::Uint(self.prev_seq),
            CborValue::Bytes(self.prev_manifest_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.tree_root.as_bytes().to_vec()),
            CborValue::Bytes(self.pack_dir_root.as_bytes().to_vec()),
            CborValue::Array(wms),
            CborValue::Bytes(self.recall_root.as_bytes().to_vec()),
            CborValue::Bytes(self.hotcache_hash.as_bytes().to_vec()),
            CborValue::Uint(self.compactor_epoch),
            CborValue::Uint(self.created_at),
        ])
    }

    /// Decodes a [`Manifest`] from canonical 12-item CBOR (`manifestLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated manifest invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;
        if items.len() != 12 {
            return Err(CatalogError::InvalidLayout { kind: "manifest" });
        }
        let catalog_id = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?
            .to_vec();
        let domain = domain_from_cbor(&items[1])?;
        let seq = items[2]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;
        let prev_seq = items[3]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;
        let prev_manifest_hash = digest_from_cbor(&items[4], "manifest")?;
        let tree_root = digest_from_cbor(&items[5], "manifest")?;
        let pack_dir_root = digest_from_cbor(&items[6], "manifest")?;
        let raw_wms = items[7]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;
        let mut watermarks = Vec::with_capacity(raw_wms.len());
        for raw_wm in raw_wms {
            let wm_items = raw_wm.as_array().ok_or(CatalogError::InvalidLayout {
                kind: "manifest.watermark",
            })?;
            if wm_items.len() != 3 {
                return Err(CatalogError::InvalidLayout {
                    kind: "manifest.watermark",
                });
            }
            let w = wm_items[0]
                .as_bytes()
                .ok_or(CatalogError::InvalidLayout {
                    kind: "manifest.watermark",
                })?
                .to_vec();
            let wm_seq = wm_items[1].as_uint().ok_or(CatalogError::InvalidLayout {
                kind: "manifest.watermark",
            })?;
            let wm_hash = digest_from_cbor(&wm_items[2], "manifest.watermark")?;
            if !valid_writer_name(&w) || (wm_seq == 0 && wm_hash != GENESIS_HASH) {
                return Err(CatalogError::MalformedValue {
                    kind: "manifest.watermark",
                });
            }
            watermarks.push((
                w,
                Watermark {
                    seq: wm_seq,
                    wal_hash: wm_hash,
                },
            ));
        }
        let recall_root = digest_from_cbor(&items[8], "manifest")?;
        let hotcache_hash = digest_from_cbor(&items[9], "manifest")?;
        let compactor_epoch = items[10]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;
        let created_at = items[11]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "manifest" })?;

        let manifest = Self {
            catalog_id,
            domain,
            seq,
            prev_seq,
            prev_manifest_hash,
            tree_root,
            pack_dir_root,
            watermarks,
            recall_root,
            hotcache_hash,
            compactor_epoch,
            created_at,
        };
        if !manifest.is_well_formed() {
            return Err(CatalogError::MalformedValue { kind: "manifest" });
        }
        Ok(manifest)
    }

    /// Encodes this manifest into canonical CBOR bytes (`encodeManifest`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let mut enc = Encoder::with_capacity(256 + self.watermarks.len().saturating_mul(64));
        enc.write_array_header(12);
        enc.write_bytes(&self.catalog_id);
        write_domain_cbor(&mut enc, &self.domain)?;
        enc.write_uint(self.seq);
        enc.write_uint(self.prev_seq);
        enc.write_bytes(self.prev_manifest_hash.as_bytes());
        enc.write_bytes(self.tree_root.as_bytes());
        enc.write_bytes(self.pack_dir_root.as_bytes());
        enc.write_array_header(self.watermarks.len() as u64);
        for (w, wm) in &self.watermarks {
            enc.write_array_header(3);
            enc.write_bytes(w);
            enc.write_uint(wm.seq);
            enc.write_bytes(wm.wal_hash.as_bytes());
        }
        enc.write_bytes(self.recall_root.as_bytes());
        enc.write_bytes(self.hotcache_hash.as_bytes());
        enc.write_uint(self.compactor_epoch);
        enc.write_uint(self.created_at);
        Ok(enc.into_bytes())
    }

    /// Decodes a [`Manifest`] from canonical CBOR bytes (`decodeManifest`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "manifest"))?;
        if len != 12 {
            return Err(CatalogError::InvalidLayout { kind: "manifest" });
        }
        let catalog_id = dec
            .read_bytes_borrowed()
            .map_err(|e| map_cbor_err(e, "manifest"))?
            .to_vec();
        let domain = read_domain_cbor(&mut dec, "manifest")?;
        let seq = dec.read_uint().map_err(|e| map_cbor_err(e, "manifest"))?;
        let prev_seq = dec.read_uint().map_err(|e| map_cbor_err(e, "manifest"))?;
        let prev_manifest_hash = read_digest_cbor(&mut dec, "manifest")?;
        let tree_root = read_digest_cbor(&mut dec, "manifest")?;
        let pack_dir_root = read_digest_cbor(&mut dec, "manifest")?;
        let wm_count = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "manifest"))?;
        let mut watermarks = Vec::with_capacity(wm_count.min(1024));
        for _ in 0..wm_count {
            let wm_len = dec
                .read_array_len()
                .map_err(|e| map_cbor_err(e, "manifest.watermark"))?;
            if wm_len != 3 {
                return Err(CatalogError::InvalidLayout {
                    kind: "manifest.watermark",
                });
            }
            let w = dec
                .read_bytes_borrowed()
                .map_err(|e| map_cbor_err(e, "manifest.watermark"))?
                .to_vec();
            let wm_seq = dec
                .read_uint()
                .map_err(|e| map_cbor_err(e, "manifest.watermark"))?;
            let wm_hash = read_digest_cbor(&mut dec, "manifest.watermark")?;
            if !valid_writer_name(&w) || (wm_seq == 0 && wm_hash != GENESIS_HASH) {
                return Err(CatalogError::MalformedValue {
                    kind: "manifest.watermark",
                });
            }
            watermarks.push((
                w,
                Watermark {
                    seq: wm_seq,
                    wal_hash: wm_hash,
                },
            ));
        }
        let recall_root = read_digest_cbor(&mut dec, "manifest")?;
        let hotcache_hash = read_digest_cbor(&mut dec, "manifest")?;
        let compactor_epoch = dec.read_uint().map_err(|e| map_cbor_err(e, "manifest"))?;
        let created_at = dec.read_uint().map_err(|e| map_cbor_err(e, "manifest"))?;
        dec.finish().map_err(|e| map_cbor_err(e, "manifest"))?;

        let manifest = Self {
            catalog_id,
            domain,
            seq,
            prev_seq,
            prev_manifest_hash,
            tree_root,
            pack_dir_root,
            watermarks,
            recall_root,
            hotcache_hash,
            compactor_epoch,
            created_at,
        };
        if !manifest.is_well_formed() {
            return Err(CatalogError::MalformedValue { kind: "manifest" });
        }
        Ok(manifest)
    }
}

/// Computes the canonical digest of `manifest` (`Terrane.Multimap.manifestHash`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn manifest_hash(manifest: &Manifest) -> Result<Digest, CatalogError> {
    let encoded = manifest.encode()?;
    Ok(domain_hash(MANIFEST_DOMAIN, &encoded))
}

/// Secondary label index entry `(label_key, label_value, rkey)`
/// (`Terrane.Multimap.SecondaryEntry`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecondaryEntry {
    /// Indexed origin label key.
    pub label_key: Vec<u8>,
    /// Origin label value.
    pub label_value: Vec<u8>,
    /// Primary record key carrying this label.
    pub rkey: RecordKey,
}

/// Builds a sorted, deduplicated secondary index over `indexed_label_keys`
/// (`Terrane.Multimap.buildSecondaryIndex`).
#[must_use]
pub fn build_secondary_index(
    indexed_label_keys: &[Vec<u8>],
    records: &[Record],
) -> Vec<SecondaryEntry> {
    let mut out = Vec::new();
    for rec in records {
        for (k, v) in &rec.val.origin_claims {
            if indexed_label_keys.contains(k) {
                out.push(SecondaryEntry {
                    label_key: k.clone(),
                    label_value: v.clone(),
                    rkey: rec.rkey.clone(),
                });
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Validates whether `cand` is an acceptable successor to `prev`
/// (`Terrane.Multimap.acceptManifest`).
#[must_use]
pub fn accept_manifest(prev: Option<&Manifest>, cand: &Manifest) -> bool {
    if !cand.is_well_formed() {
        return false;
    }
    let Some(prev) = prev else {
        return true;
    };
    let Ok(prev_hash) = manifest_hash(prev) else {
        return false;
    };
    cand.catalog_id == prev.catalog_id
        && cand.domain == prev.domain
        && cand.seq > prev.seq
        && cand.prev_seq == prev.seq
        && cand.prev_manifest_hash == prev_hash
        && cand.compactor_epoch >= prev.compactor_epoch
        && watermarks_monotonic(prev, cand)
}

/// Returns the maximum `compactor_epoch` across `manifests` (`0` when empty).
#[must_use]
pub fn max_compactor_epoch(manifests: &[Manifest]) -> u64 {
    manifests
        .iter()
        .map(|m| m.compactor_epoch)
        .max()
        .unwrap_or(0)
}

fn has_seq_equivocation(manifests: &[Manifest]) -> bool {
    let mut by_seq: BTreeMap<u64, (Option<Digest>, &Manifest)> = BTreeMap::new();
    for m in manifests {
        match by_seq.get_mut(&m.seq) {
            None => {
                by_seq.insert(m.seq, (None, m));
            }
            Some((cached_hash, first)) => {
                if *first == m {
                    continue;
                }
                let h_first = match *cached_hash {
                    Some(h) => Some(h),
                    None => {
                        let computed = manifest_hash(first).ok();
                        *cached_hash = computed;
                        computed
                    }
                };
                if h_first.is_none() || manifest_hash(m).ok() != h_first || *first != m {
                    return true;
                }
            }
        }
    }
    false
}

fn watermarks_monotonic(prev: &Manifest, cand: &Manifest) -> bool {
    if watermarks_sorted(&prev.watermarks) && watermarks_sorted(&cand.watermarks) {
        let mut j = 0usize;
        for (pw, p_wm) in &prev.watermarks {
            while j < cand.watermarks.len() && cand.watermarks[j].0.as_slice() < pw.as_slice() {
                j += 1;
            }
            let c_wm =
                if j < cand.watermarks.len() && cand.watermarks[j].0.as_slice() == pw.as_slice() {
                    cand.watermarks[j].1
                } else {
                    Watermark::EMPTY
                };
            if !(c_wm.seq > p_wm.seq || (c_wm.seq == p_wm.seq && c_wm.wal_hash == p_wm.wal_hash)) {
                return false;
            }
        }
        return true;
    }

    let mut cand_map: BTreeMap<&[u8], Watermark> = BTreeMap::new();
    for (cw, c_wm) in &cand.watermarks {
        cand_map.entry(cw.as_slice()).or_insert(*c_wm);
    }
    prev.watermarks.iter().all(|(w, p_wm)| {
        let c_wm = cand_map
            .get(w.as_slice())
            .copied()
            .unwrap_or(Watermark::EMPTY);
        c_wm.seq > p_wm.seq || (c_wm.seq == p_wm.seq && c_wm.wal_hash == p_wm.wal_hash)
    })
}

fn resolve_from_trusted(trusted: &[Manifest]) -> Option<Manifest> {
    if trusted.is_empty() {
        return None;
    }
    let max_ep = max_compactor_epoch(trusted);
    let top_raw: Vec<Manifest> = trusted
        .iter()
        .filter(|m| m.compactor_epoch == max_ep)
        .cloned()
        .collect();
    if has_seq_equivocation(&top_raw) {
        return None;
    }
    let mut top_sorted = top_raw;
    top_sorted.sort_by_key(|m| m.seq);
    top_sorted.dedup_by(|a, b| a.seq == b.seq);
    let first_top = top_sorted.first()?;

    let linked_pred = if first_top.prev_seq > 0 {
        let preds: Vec<&Manifest> = trusted
            .iter()
            .filter(|m| m.compactor_epoch < max_ep && m.seq == first_top.prev_seq)
            .collect();
        if preds.is_empty() {
            // Historical predecessor at `prev_seq` was already GC'd.
            None
        } else if let Some(exact) = preds
            .iter()
            .copied()
            .find(|m| manifest_hash(m).ok() == Some(first_top.prev_manifest_hash))
        {
            Some(exact)
        } else {
            // Trusted lower-epoch manifest(s) exist at `first_top.prev_seq`,
            // yet none matches `first_top.prev_manifest_hash`. Fail closed on
            // any watermark/wal_hash regression against those predecessors and
            // on an unconfirmed sole handoff (`top_sorted.len() == 1`) so a
            // corrupted or forged `prev_manifest_hash` cannot bypass
            // `accept_manifest`. When `max_ep` has already progressed past
            // `first_top` (`top_sorted.len() >= 2`) and all lower-epoch
            // manifests at `prev_seq` remain watermark-monotonic with
            // `first_top`, tolerate a delayed zombie landing on a GC-vacated
            // slot (`resolveLatest_ignores_lower_epoch_zombie_any_seq`).
            let monotonic_with_all = preds
                .iter()
                .all(|pred| watermarks_monotonic(pred, first_top));
            if top_sorted.len() == 1 || !monotonic_with_all {
                return None;
            }
            None
        }
    } else {
        None
    };

    let mut prev = linked_pred.cloned();
    for m in &top_sorted {
        if !accept_manifest(prev.as_ref(), m) {
            return None;
        }
        prev = Some(m.clone());
    }
    prev
}

/// Zombie-safe, catalog-bound, chain-linked, equivocation-failing-closed
/// manifest resolution (`Terrane.Multimap.resolveLatestManifest`).
#[must_use]
pub fn resolve_latest_manifest<F>(
    expected_catalog_id: &[u8],
    domain: &Domain,
    is_trusted: F,
    latest_hint: Option<&Manifest>,
    listed: &[Manifest],
) -> Option<Manifest>
where
    F: Fn(&Manifest) -> bool,
{
    let mut all = Vec::with_capacity(listed.len() + usize::from(latest_hint.is_some()));
    if let Some(h) = latest_hint {
        all.push(h.clone());
    }
    all.extend_from_slice(listed);
    let trusted: Vec<Manifest> = all
        .into_iter()
        .filter(|m| {
            m.catalog_id == expected_catalog_id
                && &m.domain == domain
                && m.is_well_formed()
                && is_trusted(m)
        })
        .collect();
    resolve_from_trusted(&trusted)
}

/// Key-bound manifest resolution failing closed on any key-`(epoch, seq)`
/// mismatch (`Terrane.Multimap.resolveLatestManifestKeyed`).
#[must_use]
pub fn resolve_latest_manifest_keyed<F>(
    expected_catalog_id: &[u8],
    domain: &Domain,
    is_trusted: F,
    latest_hint: Option<&Manifest>,
    listed: &[(Vec<u8>, Manifest)],
) -> Option<Manifest>
where
    F: Fn(&Manifest) -> bool,
{
    let has_key_mismatch = listed.iter().any(|(key, m)| {
        matches!(
            CatalogKey::parse_bytes(key),
            Ok(CatalogKey::Manifest {
                domain: ref kd,
                epoch,
                seq,
            }) if kd == domain
                && (epoch != m.compactor_epoch || seq != m.seq)
                && m.catalog_id == expected_catalog_id
                && &m.domain == domain
                && m.is_well_formed()
                && is_trusted(m)
        )
    });
    if has_key_mismatch {
        return None;
    }
    let matched: Vec<Manifest> = listed
        .iter()
        .filter_map(|(key, m)| match CatalogKey::parse_bytes(key) {
            Ok(CatalogKey::Manifest {
                domain: kd,
                epoch,
                seq,
            }) if &kd == domain && epoch == m.compactor_epoch && seq == m.seq => Some(m.clone()),
            _ => None,
        })
        .collect();
    resolve_latest_manifest(
        expected_catalog_id,
        domain,
        is_trusted,
        latest_hint,
        &matched,
    )
}

/// Compactor fencing lease stored at `<domain>/leases/compact`
/// (`Terrane.Multimap.CompactLease`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactLease {
    /// 16-byte `STORE` UUID (rotated on disaster-recovery `restore`).
    pub store: Vec<u8>,
    /// UTF-8 identifier of the active compactor instance.
    pub holder: Vec<u8>,
    /// Strictly monotonic compactor fencing epoch.
    pub epoch: u64,
    /// Server-time lease expiry timestamp (seconds since Unix epoch).
    pub expires_at: u64,
    /// Safety margin in seconds before expiry during which the holder stops writing.
    pub margin: u64,
}

impl CompactLease {
    /// Returns whether this lease satisfies structural invariants (`CompactLease.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.store.len() == STORE_UUID_LEN && valid_utf8(&self.holder) && self.margin > 0
    }

    /// Returns whether this lease is expired at object-store time `store_now`.
    #[must_use]
    pub const fn is_expired(&self, store_now: u64) -> bool {
        self.expires_at <= store_now
    }

    /// Returns whether `current` is vacant for `store` at `store_now` (absent,
    /// naming a foreign store UUID, or expired).
    #[must_use]
    pub fn is_vacant(store: &[u8], store_now: u64, current: Option<&Self>) -> bool {
        match current {
            None => true,
            Some(old) => old.store != store || old.is_expired(store_now),
        }
    }

    /// Returns whether `holder` at `epoch` for `store` currently holds a live
    /// lease with safety margin remaining at `store_now`.
    #[must_use]
    pub fn permits(&self, store: &[u8], holder: &[u8], epoch: u64, store_now: u64) -> bool {
        self.store == store
            && self.holder == holder
            && self.epoch == epoch
            && store_now
                .checked_add(self.margin)
                .is_some_and(|limit| limit < self.expires_at)
    }

    /// Converts this lease into its canonical 5-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.store.clone()),
            CborValue::Text(self.holder.clone()),
            CborValue::Uint(self.epoch),
            CborValue::Uint(self.expires_at),
            CborValue::Uint(self.margin),
        ])
    }

    /// Decodes a [`CompactLease`] from canonical 5-item CBOR (`compactLeaseLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "compact_lease",
        })?;
        if items.len() != 5 {
            return Err(CatalogError::InvalidLayout {
                kind: "compact_lease",
            });
        }
        let store = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "compact_lease",
            })?
            .to_vec();
        let holder = items[1]
            .as_text_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "compact_lease",
            })?
            .to_vec();
        let epoch = items[2].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "compact_lease",
        })?;
        let expires_at = items[3].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "compact_lease",
        })?;
        let margin = items[4].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "compact_lease",
        })?;

        let lease = Self {
            store,
            holder,
            epoch,
            expires_at,
            margin,
        };
        if !lease.is_well_formed() {
            return Err(CatalogError::MalformedValue {
                kind: "compact_lease",
            });
        }
        Ok(lease)
    }

    /// Encodes this lease into canonical CBOR bytes (`encodeCompactLease`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::MalformedValue`] or [`CatalogError::Cbor`].
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::MalformedValue {
                kind: "compact_lease",
            });
        }
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`CompactLease`] from canonical CBOR bytes (`decodeCompactLease`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }
}

/// Acquires or takes over `<domain>/leases/compact` (`Terrane.Multimap.takeoverLease`).
///
/// Advances `epoch` strictly above both any prior lease epoch and
/// `observed_max_epoch` listed in `manifests/`.
#[must_use]
pub fn takeover_lease(
    store: &[u8],
    current: Option<&CompactLease>,
    new_holder: &[u8],
    store_now: u64,
    term: u64,
    margin: u64,
    observed_max_epoch: u64,
) -> Option<CompactLease> {
    if store.len() != STORE_UUID_LEN || !valid_utf8(new_holder) || margin == 0 || term <= margin {
        return None;
    }
    let expires_at = store_now.checked_add(term)?;
    if !CompactLease::is_vacant(store, store_now, current) {
        return None;
    }
    let base_epoch = current.map_or(observed_max_epoch, |old| old.epoch.max(observed_max_epoch));
    let next_epoch = base_epoch.checked_add(1)?;
    Some(CompactLease {
        store: store.to_vec(),
        holder: new_holder.to_vec(),
        epoch: next_epoch,
        expires_at,
        margin,
    })
}

/// Renews an active [`CompactLease`] monotonically without changing `epoch`
/// (`Terrane.Multimap.renewLease`).
#[must_use]
pub fn renew_lease(
    current: &CompactLease,
    store: &[u8],
    holder: &[u8],
    epoch: u64,
    store_now: u64,
    term: u64,
) -> Option<CompactLease> {
    if current.margin == 0 || term <= current.margin {
        return None;
    }
    let new_expires = store_now.checked_add(term)?;
    if new_expires < current.expires_at {
        return None;
    }
    if !current.permits(store, holder, epoch, store_now) {
        return None;
    }
    Some(CompactLease {
        expires_at: new_expires,
        ..current.clone()
    })
}

/// Converts a validated [`AttributedEntry`] into a multimap [`Record`]
/// (`Terrane.Multimap.recordOfAttributed`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if digest derivation fails.
pub fn record_of_attributed<A: TokenSignatureScheme>(
    auth_scheme: &A,
    ae: &AttributedEntry,
) -> Result<Record, CatalogError> {
    let token_id = crate::recall::root_token_id(auth_scheme, &ae.token.root);
    let variant_id = compute_variant_id(&ae.domain, token_id, &ae.entry)?;
    let unsigned_payload_hash = compute_unsigned_payload_hash(&ae.domain, &ae.entry)?;
    Ok(Record {
        rkey: RecordKey {
            ns: ae.entry.ns.clone(),
            key: ae.entry.key.clone(),
            variant_id,
        },
        val: EntryValue {
            content_id: ae.entry.content_id,
            unsigned_payload_hash,
            writer_token_id: token_id,
            metadata: ae.entry.metadata.clone(),
            origin_claims: sort_labels(&ae.token.root.claims),
            attested_at: ae.effective_attested_at,
            kind: ae.entry.kind,
        },
    })
}

fn normalize_records_owned(mut records: Vec<Record>) -> Vec<Record> {
    records.sort_by(|a, b| a.rkey.cmp(&b.rkey));
    let mut out: Vec<Record> = Vec::with_capacity(records.len());
    for rec in records {
        if let Some(last) = out.last_mut()
            && last.rkey == rec.rkey
        {
            last.val = merge_value(&last.val, &rec.val);
            continue;
        }
        out.push(rec);
    }
    out
}

fn merge_records_owned_right(a: &[Record], b: Vec<Record>) -> Vec<Record> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let mut i = 0usize;
    let mut b_iter = b.into_iter().peekable();
    while i < a.len() {
        let Some(b_rec) = b_iter.peek() else {
            break;
        };
        match a[i].rkey.cmp(&b_rec.rkey) {
            std::cmp::Ordering::Less => {
                out.push(a[i].clone());
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                if let Some(owned_b) = b_iter.next() {
                    out.push(owned_b);
                }
            }
            std::cmp::Ordering::Equal => {
                if let Some(owned_b) = b_iter.next() {
                    out.push(Record {
                        rkey: owned_b.rkey,
                        val: merge_value(&a[i].val, &owned_b.val),
                    });
                }
                i += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend(b_iter);
    out
}

/// Overlays validated L0 [`AttributedEntry`] values onto a canonical L1
/// multimap (`Terrane.Multimap.overlayAttributed`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if digest derivation fails.
pub fn overlay_attributed<A: TokenSignatureScheme>(
    auth_scheme: &A,
    l1: &[Record],
    l0_entries: &[AttributedEntry],
) -> Result<Vec<Record>, CatalogError> {
    struct CachedRootAttribution<'a> {
        root: &'a RootBlock,
        token_id: Digest,
        claims: Vec<(Vec<u8>, Vec<u8>)>,
    }

    if l0_entries.is_empty() {
        return Ok(l1.to_vec());
    }
    let mut l0_records = Vec::with_capacity(l0_entries.len());
    let mut cached_root: Option<CachedRootAttribution<'_>> = None;
    for ae in l0_entries {
        let (token_id, origin_claims) = match cached_root.as_ref() {
            Some(prev) if prev.root == &ae.token.root => (prev.token_id, prev.claims.clone()),
            _ => {
                let tid = crate::recall::root_token_id(auth_scheme, &ae.token.root);
                let claims = sort_labels(&ae.token.root.claims);
                cached_root = Some(CachedRootAttribution {
                    root: &ae.token.root,
                    token_id: tid,
                    claims: claims.clone(),
                });
                (tid, claims)
            }
        };
        let variant_id = compute_variant_id(&ae.domain, token_id, &ae.entry)?;
        let unsigned_payload_hash = compute_unsigned_payload_hash(&ae.domain, &ae.entry)?;
        l0_records.push(Record {
            rkey: RecordKey {
                ns: ae.entry.ns.clone(),
                key: ae.entry.key.clone(),
                variant_id,
            },
            val: EntryValue {
                content_id: ae.entry.content_id,
                unsigned_payload_hash,
                writer_token_id: token_id,
                metadata: ae.entry.metadata.clone(),
                origin_claims,
                attested_at: ae.effective_attested_at,
                kind: ae.entry.kind,
            },
        });
    }
    let normalized_l0 = normalize_records_owned(l0_records);
    Ok(merge_records_owned_right(l1, normalized_l0))
}

/// Returns whether a raw store key is cleared during catalog disaster-recovery
/// restore (`gc/trash-meta/...`, `gc/quarantine-wal/...`, `<domain>/leases/compact`).
#[must_use]
pub fn is_restore_cleared_catalog_key(key: &[u8]) -> bool {
    matches!(
        StoreKey::parse_bytes(key),
        Ok(StoreKey::MetaTombstone { .. } | StoreKey::WalQuarantine { .. })
    ) || matches!(
        CatalogKey::parse_bytes(key),
        Ok(CatalogKey::CompactLease { .. })
    )
}

/// Filters out transient metadata tombstones, WAL quarantine markers, and
/// compactor leases during catalog restore (`Terrane.Multimap.restoreCatalog`).
#[must_use]
pub fn restore_catalog(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    entries
        .iter()
        .filter(|(k, _)| !is_restore_cleared_catalog_key(k))
        .cloned()
        .collect()
}
