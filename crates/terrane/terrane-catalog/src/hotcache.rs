//! LSB-first Bloom bitsets and zero-trust L1 `Hotcache` lookup and prefix scan
//! (`Terrane.Multimap.Manifest`).
//!
//! # Wire layout
//!
//! ```text
//! hotcache = [bytes(root(32B)), [[bytes(k), bytes(nodeId(32B))], ...],
//!             [zone_shard_meta, ...], uint(bloomBits), bytes(packedBloom)]
//! ```

use std::collections::BTreeMap;

use terrane_cbor::{CborValue, Decoder, Encoder};
use terrane_core::base::Digest;

use crate::error::CatalogError;
use crate::multimap::{
    Manifest, Record, RecordKey, SHARD_DOMAIN, ZoneShardMeta, composite_key, decode_shard,
    is_canonical, is_valid_multimap, lookup_records_sorted, prefix_scan_sorted, prolly_leaf_shards,
    read_zone_shard_meta_cbor, shard_digest, shard_tree_root, shards_ordered,
    write_zone_shard_meta_cbor,
};
use crate::wal::{CborHashWriter, digest_from_cbor, domain_hash, map_cbor_err, read_digest_cbor};

/// Domain-separation prefix for `Hotcache` digests committed in `Manifest.hotcache_hash`.
pub const HOTCACHE_DOMAIN: &[u8] = b"terrane-hotcache-v1";

/// Computes one Bloom bit index for hash function `k` (`0` or `1`) over `(ns, key)`
/// (`Terrane.Multimap.bloomHash`).
#[must_use]
pub fn bloom_bit_index(num_bits: usize, k: u8, ns: &[u8], key: &[u8]) -> usize {
    if num_bits == 0 {
        return 0;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[k]);
    hasher.update(ns);
    hasher.update(&[0x00]);
    hasher.update(key);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    (v % (num_bits as u64)) as usize
}

/// Packs a bit slice LSB-first into bytes (`Terrane.Multimap.packBits`).
#[must_use]
pub fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (idx, &bit) in bits.iter().enumerate() {
        if bit {
            out[idx / 8] |= 1u8 << (idx % 8);
        }
    }
    out
}

/// Unpacks `num_bits` bits LSB-first from `bytes`, rejecting wrong byte lengths
/// or any non-zero trailing padding bits (`Terrane.Multimap.unpackBits`).
#[must_use]
pub fn unpack_bits(num_bits: usize, bytes: &[u8]) -> Option<Vec<bool>> {
    let expected_bytes = num_bits.div_ceil(8);
    if bytes.len() != expected_bytes {
        return None;
    }
    let trailing = num_bits % 8;
    if trailing != 0
        && let Some(&last) = bytes.last()
        && (last >> trailing) != 0
    {
        return None;
    }
    let mut out = Vec::with_capacity(num_bits);
    for idx in 0..num_bits {
        let bit = ((bytes[idx / 8] >> (idx % 8)) & 1) == 1;
        out.push(bit);
    }
    Some(out)
}

/// Returns whether `bytes` is a canonical LSB-first packed bitset of
/// `num_bits` bits (`num_bits > 0`, exact byte length, and zero trailing
/// padding bits).
#[must_use]
pub fn packed_bloom_well_formed(num_bits: usize, bytes: &[u8]) -> bool {
    if num_bits == 0 || bytes.len() != num_bits.div_ceil(8) {
        return false;
    }
    let trailing = num_bits % 8;
    if trailing != 0
        && let Some(&last) = bytes.last()
        && (last >> trailing) != 0
    {
        return false;
    }
    true
}

/// Builds a packed LSB-first 2-hash Bloom filter over `keys` (`Terrane.Multimap.buildBloom`).
#[must_use]
pub fn build_bloom(num_bits: usize, keys: &[RecordKey]) -> Vec<u8> {
    let mut bytes = vec![0u8; num_bits.div_ceil(8)];
    if num_bits == 0 {
        return bytes;
    }
    for rk in keys {
        let i0 = bloom_bit_index(num_bits, 0, &rk.ns, &rk.key);
        let i1 = bloom_bit_index(num_bits, 1, &rk.ns, &rk.key);
        bytes[i0 >> 3] |= 1u8 << (i0 & 7);
        bytes[i1 >> 3] |= 1u8 << (i1 & 7);
    }
    bytes
}

/// Tests whether `(ns, key)` may be present in packed LSB-first `bloom`
/// (`Terrane.Multimap.bloomTest`).
#[must_use]
pub fn bloom_test(num_bits: usize, bloom: &[u8], ns: &[u8], key: &[u8]) -> bool {
    if !packed_bloom_well_formed(num_bits, bloom) {
        return false;
    }
    let i0 = bloom_bit_index(num_bits, 0, ns, key);
    if ((bloom[i0 >> 3] >> (i0 & 7)) & 1) == 0 {
        return false;
    }
    let i1 = bloom_bit_index(num_bits, 1, ns, key);
    ((bloom[i1 >> 3] >> (i1 & 7)) & 1) == 1
}

/// Compact L1 hotcache pairing a Prolly zone map and packed LSB-first Bloom filter
/// (`Terrane.Multimap.Hotcache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hotcache {
    /// Prolly multimap root (`shard_tree_root(&shards)`).
    pub root: Digest,
    /// Optional cached top-level `(boundary_key, node_id)` entries.
    pub top_levels: Vec<(Vec<u8>, Digest)>,
    /// Ordered leaf shard zone metadata.
    pub shards: Vec<ZoneShardMeta>,
    /// Number of bits in the Bloom filter (`> 0`).
    pub bloom_bits: usize,
    /// Packed LSB-first Bloom filter bytes (`bloom.len() == bloom_bits.div_ceil(8)`,
    /// with zero trailing padding bits).
    pub bloom: Vec<u8>,
}

impl Hotcache {
    /// Returns whether `self.bloom` has exact packed length for `self.bloom_bits`
    /// (`> 0`) and zero trailing padding bits.
    #[must_use]
    pub fn bloom_is_well_formed(&self) -> bool {
        packed_bloom_well_formed(self.bloom_bits, &self.bloom)
    }

    /// Tests whether `(ns, key)` may be present in this hotcache's Bloom filter.
    #[must_use]
    pub fn bloom_test(&self, ns: &[u8], key: &[u8]) -> bool {
        bloom_test(self.bloom_bits, &self.bloom, ns, key)
    }

    /// Converts this hotcache into its canonical 5-item [`CborValue`] (`hotcacheLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let top_levels = self
            .top_levels
            .iter()
            .map(|(k, nid)| {
                CborValue::Array(vec![
                    CborValue::Bytes(k.clone()),
                    CborValue::Bytes(nid.as_bytes().to_vec()),
                ])
            })
            .collect();
        let shards = self.shards.iter().map(ZoneShardMeta::to_cbor).collect();
        CborValue::Array(vec![
            CborValue::Bytes(self.root.as_bytes().to_vec()),
            CborValue::Array(top_levels),
            CborValue::Array(shards),
            CborValue::Uint(self.bloom_bits as u64),
            CborValue::Bytes(self.bloom.clone()),
        ])
    }

    /// Decodes a [`Hotcache`] from canonical 5-item CBOR (`hotcacheLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR, zero `bloom_bits`, or non-zero
    /// trailing Bloom padding bits.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "hotcache" })?;
        if items.len() != 5 {
            return Err(CatalogError::InvalidLayout { kind: "hotcache" });
        }
        let root = digest_from_cbor(&items[0], "hotcache")?;
        let raw_tops = items[1]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "hotcache" })?;
        let mut top_levels = Vec::with_capacity(raw_tops.len());
        for raw_top in raw_tops {
            let pair = raw_top.as_array().ok_or(CatalogError::InvalidLayout {
                kind: "hotcache.top_level",
            })?;
            if pair.len() != 2 {
                return Err(CatalogError::InvalidLayout {
                    kind: "hotcache.top_level",
                });
            }
            let k = pair[0]
                .as_bytes()
                .ok_or(CatalogError::InvalidLayout {
                    kind: "hotcache.top_level",
                })?
                .to_vec();
            let nid = digest_from_cbor(&pair[1], "hotcache.top_level")?;
            top_levels.push((k, nid));
        }

        let raw_shards = items[2]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "hotcache" })?;
        let mut shards = Vec::with_capacity(raw_shards.len());
        for raw_shard in raw_shards {
            shards.push(ZoneShardMeta::from_cbor(raw_shard)?);
        }

        let bloom_bits_u64 = items[3]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "hotcache" })?;
        let bloom_bits =
            usize::try_from(bloom_bits_u64).map_err(|_| CatalogError::MalformedValue {
                kind: "hotcache.bloom_bits",
            })?;
        if bloom_bits == 0 {
            return Err(CatalogError::MalformedValue {
                kind: "hotcache.bloom_bits",
            });
        }
        let bloom_bytes = items[4]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "hotcache" })?;
        if !packed_bloom_well_formed(bloom_bits, bloom_bytes) {
            return Err(CatalogError::MalformedValue {
                kind: "hotcache.bloom",
            });
        }

        Ok(Self {
            root,
            top_levels,
            shards,
            bloom_bits,
            bloom: bloom_bytes.to_vec(),
        })
    }

    /// Encodes this hotcache into canonical CBOR bytes (`encodeHotcache`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let estimated = 64
            + self.bloom.len()
            + self
                .top_levels
                .iter()
                .map(|(k, _)| 40 + k.len())
                .sum::<usize>()
            + self
                .shards
                .iter()
                .map(|s| 40 + s.min_key.len() + s.max_key.len())
                .sum::<usize>();
        let mut enc = Encoder::with_capacity(estimated);
        enc.write_array_header(5);
        enc.write_bytes(self.root.as_bytes());
        enc.write_array_header(self.top_levels.len() as u64);
        for (k, nid) in &self.top_levels {
            enc.write_array_header(2);
            enc.write_bytes(k);
            enc.write_bytes(nid.as_bytes());
        }
        enc.write_array_header(self.shards.len() as u64);
        for shard in &self.shards {
            write_zone_shard_meta_cbor(&mut enc, shard);
        }
        enc.write_uint(self.bloom_bits as u64);
        enc.write_bytes(&self.bloom);
        Ok(enc.into_bytes())
    }

    /// Decodes a [`Hotcache`] from canonical CBOR bytes (`decodeHotcache`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "hotcache"))?;
        if len != 5 {
            return Err(CatalogError::InvalidLayout { kind: "hotcache" });
        }
        let root = read_digest_cbor(&mut dec, "hotcache")?;
        let top_count = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "hotcache"))?;
        let mut top_levels = Vec::with_capacity(top_count.min(1024));
        for _ in 0..top_count {
            let pair_len = dec
                .read_array_len()
                .map_err(|e| map_cbor_err(e, "hotcache.top_level"))?;
            if pair_len != 2 {
                return Err(CatalogError::InvalidLayout {
                    kind: "hotcache.top_level",
                });
            }
            let k = dec
                .read_bytes_borrowed()
                .map_err(|e| map_cbor_err(e, "hotcache.top_level"))?
                .to_vec();
            let nid = read_digest_cbor(&mut dec, "hotcache.top_level")?;
            top_levels.push((k, nid));
        }

        let shard_count = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "hotcache"))?;
        let mut shards = Vec::with_capacity(shard_count.min(1024));
        for _ in 0..shard_count {
            shards.push(read_zone_shard_meta_cbor(&mut dec)?);
        }

        let bloom_bits_u64 = dec.read_uint().map_err(|e| map_cbor_err(e, "hotcache"))?;
        let bloom_bits =
            usize::try_from(bloom_bits_u64).map_err(|_| CatalogError::MalformedValue {
                kind: "hotcache.bloom_bits",
            })?;
        if bloom_bits == 0 {
            return Err(CatalogError::MalformedValue {
                kind: "hotcache.bloom_bits",
            });
        }
        let bloom_bytes = dec
            .read_bytes_borrowed()
            .map_err(|e| map_cbor_err(e, "hotcache"))?;
        if !packed_bloom_well_formed(bloom_bits, bloom_bytes) {
            return Err(CatalogError::MalformedValue {
                kind: "hotcache.bloom",
            });
        }
        let bloom = bloom_bytes.to_vec();
        dec.finish().map_err(|e| map_cbor_err(e, "hotcache"))?;

        Ok(Self {
            root,
            top_levels,
            shards,
            bloom_bits,
            bloom,
        })
    }

    /// Returns whether this hotcache has a well-formed packed Bloom bitset and
    /// ordered zone shards (`Terrane.Multimap.hotcacheWellFormed`).
    ///
    /// Validates all structural invariants directly in memory without
    /// allocating a CBOR encode/decode round-trip.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.bloom_is_well_formed() && shards_ordered(&self.shards)
    }
}

/// Computes the canonical digest of `hc` committed in `Manifest.hotcache_hash`
/// (`Terrane.Multimap.hotcacheDigest`) by streaming CBOR directly into BLAKE3
/// with zero heap allocations.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn hotcache_digest(hc: &Hotcache) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(HOTCACHE_DOMAIN);
    hw.write_array_header(5);
    hw.write_bytes(hc.root.as_bytes());
    hw.write_array_header(hc.top_levels.len() as u64);
    for (k, nid) in &hc.top_levels {
        hw.write_array_header(2);
        hw.write_bytes(k);
        hw.write_bytes(nid.as_bytes());
    }
    hw.write_array_header(hc.shards.len() as u64);
    for shard in &hc.shards {
        hw.write_array_header(3);
        hw.write_bytes(&shard.min_key);
        hw.write_bytes(&shard.max_key);
        hw.write_bytes(shard.node_id.as_bytes());
    }
    hw.write_uint(hc.bloom_bits as u64);
    hw.write_bytes(&hc.bloom);
    Ok(hw.finalize())
}

/// Content-addressed external shard pair `(shard_digest, records)`.
pub type ExternalShard = (Digest, Vec<Record>);

/// Builds a [`Hotcache`] and its content-addressed external shard map from a
/// canonical multimap (`Terrane.Multimap.buildHotcacheWithShards`).
///
/// # Errors
///
/// Returns [`CatalogError::MalformedValue`] if `bloom_bits == 0`, or
/// [`CatalogError::Cbor`] if hashing fails.
pub fn build_hotcache_with_shards(
    records: &[Record],
    bloom_bits: usize,
) -> Result<(Hotcache, Vec<ExternalShard>), CatalogError> {
    if bloom_bits == 0 {
        return Err(CatalogError::MalformedValue {
            kind: "hotcache.bloom_bits",
        });
    }
    let pairs = prolly_leaf_shards(records)?;
    let metas: Vec<ZoneShardMeta> = pairs.iter().map(|(m, _)| m.clone()).collect();
    let shard_blobs: Vec<(Digest, Vec<Record>)> =
        pairs.into_iter().map(|(m, rs)| (m.node_id, rs)).collect();
    let root = shard_tree_root(&metas)?;
    let mut bloom = vec![0u8; bloom_bits.div_ceil(8)];
    for rec in records {
        let i0 = bloom_bit_index(bloom_bits, 0, &rec.rkey.ns, &rec.rkey.key);
        let i1 = bloom_bit_index(bloom_bits, 1, &rec.rkey.ns, &rec.rkey.key);
        bloom[i0 >> 3] |= 1u8 << (i0 & 7);
        bloom[i1 >> 3] |= 1u8 << (i1 & 7);
    }
    let top_levels: Vec<(Vec<u8>, Digest)> = metas
        .iter()
        .map(|s| (s.max_key.clone(), s.node_id))
        .collect();
    let hc = Hotcache {
        root,
        top_levels,
        shards: metas,
        bloom_bits,
        bloom,
    };
    Ok((hc, shard_blobs))
}

fn verify_hotcache_against_manifest(manifest: &Manifest, hc: &Hotcache) -> bool {
    if !hc.is_well_formed() {
        return false;
    }
    if hc.root != manifest.tree_root {
        return false;
    }
    let Ok(computed_tree_root) = shard_tree_root(&hc.shards) else {
        return false;
    };
    if computed_tree_root != manifest.tree_root {
        return false;
    }
    let Ok(hc_digest) = hotcache_digest(hc) else {
        return false;
    };
    hc_digest == manifest.hotcache_hash
}

/// Zero-trust point lookup through `hc` verified against `manifest`
/// (`Terrane.Multimap.hotcacheLookup`).
///
/// Returns `None` on any authentication or shard-digest failure (fail-closed!),
/// or `Some(records)` containing every matching record for `(ns, key)`.
#[must_use]
pub fn hotcache_lookup<F>(
    manifest: &Manifest,
    hc: &Hotcache,
    mut fetch_shard: F,
    ns: &[u8],
    key: &[u8],
) -> Option<Vec<Record>>
where
    F: FnMut(Digest) -> Option<Vec<Record>>,
{
    if !verify_hotcache_against_manifest(manifest, hc) {
        return None;
    }
    if !hc.bloom_test(ns, key) {
        return Some(Vec::new());
    }

    let ck = composite_key(ns, key);
    // `hc.shards` is verified monotonically ordered (`a.max_key <= b.min_key`),
    // so binary-search for the first shard whose `max_key >= ck`.
    let start = hc
        .shards
        .partition_point(|meta| meta.max_key.as_slice() < ck.as_slice());
    let mut out = Vec::new();
    for meta in &hc.shards[start..] {
        if meta.min_key.as_slice() > ck.as_slice() {
            break;
        }
        if !meta.contains(&ck) {
            continue;
        }
        let shard = fetch_shard(meta.node_id)?;
        if !is_valid_multimap(&shard) || shard_digest(&shard).ok()? != meta.node_id {
            return None;
        }
        out.extend(lookup_records_sorted(&shard, ns, key));
    }
    if !is_canonical(&out) {
        return None;
    }
    Some(out)
}

/// Returns whether a zone shard's `[min_key, max_key]` interval can overlap any
/// key in `ns` starting with `key_prefix` (`ZoneShardMeta.overlapsPrefix`).
#[must_use]
pub fn shard_overlaps_prefix(meta: &ZoneShardMeta, ns: &[u8], key_prefix: &[u8]) -> bool {
    let low = composite_key(ns, key_prefix);
    if meta.max_key < low {
        return false;
    }
    // Check if min_key is strictly past all keys starting with `low`:
    // `meta.min_key` is past `low*` iff `meta.min_key > low` and `!meta.min_key.starts_with(&low)`.
    if meta.min_key > low && !meta.min_key.starts_with(&low) {
        return false;
    }
    true
}

/// Zero-trust prefix scan through `hc` verified against `manifest`
/// (`Terrane.Multimap.hotcachePrefixScan`).
///
/// Never short-circuits on the point-lookup Bloom filter: walks every zone
/// shard overlapping `(ns, key_prefix)`, verifying each shard's validity and
/// digest against `manifest.tree_root`.
#[must_use]
pub fn hotcache_prefix_scan<F>(
    manifest: &Manifest,
    hc: &Hotcache,
    mut fetch_shard: F,
    ns: &[u8],
    key_prefix: &[u8],
) -> Option<Vec<Record>>
where
    F: FnMut(Digest) -> Option<Vec<Record>>,
{
    if !verify_hotcache_against_manifest(manifest, hc) {
        return None;
    }

    let low = composite_key(ns, key_prefix);
    let start = hc
        .shards
        .partition_point(|meta| meta.max_key.as_slice() < low.as_slice());
    let mut out = Vec::new();
    for meta in &hc.shards[start..] {
        if meta.min_key.as_slice() > low.as_slice() && !meta.min_key.starts_with(&low) {
            break;
        }
        if !shard_overlaps_prefix(meta, ns, key_prefix) {
            continue;
        }
        let shard = fetch_shard(meta.node_id)?;
        if !is_valid_multimap(&shard) || shard_digest(&shard).ok()? != meta.node_id {
            return None;
        }
        out.extend(prefix_scan_sorted(&shard, ns, key_prefix));
    }
    Some(out)
}

/// Content-addressed L1 multimap shard whose canonical validity and
/// [`SHARD_DOMAIN`] digest have been cryptographically verified once.
///
/// Constructible only through [`VerifiedShard::verify`] or
/// [`VerifiedShard::from_verified_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedShard {
    node_id: Digest,
    records: Vec<Record>,
}

impl VerifiedShard {
    /// Verifies that `records` is a valid canonical multimap shard whose
    /// [`shard_digest`] equals `expected_id`.
    #[must_use]
    pub fn verify(expected_id: Digest, records: Vec<Record>) -> Option<Self> {
        if !is_valid_multimap(&records) || shard_digest(&records).ok()? != expected_id {
            return None;
        }
        Some(Self {
            node_id: expected_id,
            records,
        })
    }

    /// Decodes canonical CBOR shard bytes and verifies their [`SHARD_DOMAIN`]
    /// digest against `expected_id` without re-encoding.
    #[must_use]
    pub fn from_verified_bytes(expected_id: Digest, raw: &[u8]) -> Option<Self> {
        let records = decode_shard(raw).ok()?;
        if !is_valid_multimap(&records) || domain_hash(SHARD_DOMAIN, raw) != expected_id {
            return None;
        }
        Some(Self {
            node_id: expected_id,
            records,
        })
    }

    /// Returns the verified content-addressed shard digest.
    #[must_use]
    pub const fn node_id(&self) -> Digest {
        self.node_id
    }

    /// Returns the verified, canonical sorted slice of records in this shard.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }
}

/// Pre-verified L1 [`Hotcache`] and complete set of [`VerifiedShard`]s bound
/// to a specific [`Manifest`] `(tree_root, hotcache_hash)` pair.
///
/// Constructed once on manifest load via [`VerifiedHotcache::verify`], this
/// allows gateways and readers to serve repeated [`VerifiedHotcache::lookup`]
/// and [`VerifiedHotcache::prefix_scan`] queries in `O(log S + log R)` with
/// zero per-request CBOR re-encoding or BLAKE3 tree/shard re-hashing, while
/// still failing closed whenever a caller supplies a [`Manifest`] whose
/// `(tree_root, hotcache_hash)` does not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHotcache {
    manifest_tree_root: Digest,
    manifest_hotcache_hash: Digest,
    hotcache: Hotcache,
    shards: BTreeMap<Digest, VerifiedShard>,
}

impl VerifiedHotcache {
    /// Cryptographically verifies `hc` against `manifest` (`hc.is_well_formed()`,
    /// `hc.root == manifest.tree_root`, `shard_tree_root(&hc.shards) == manifest.tree_root`,
    /// `hotcache_digest(&hc) == manifest.hotcache_hash`) and verifies every
    /// shard referenced by `hc.shards`.
    ///
    /// Returns `None` on any missing shard or authentication failure (fail-closed).
    #[must_use]
    pub fn verify(
        manifest: &Manifest,
        hc: Hotcache,
        shards: Vec<(Digest, Vec<Record>)>,
    ) -> Option<Self> {
        if !verify_hotcache_against_manifest(manifest, &hc) {
            return None;
        }
        let mut by_id: BTreeMap<Digest, Vec<Record>> = shards.into_iter().collect();
        let mut verified = BTreeMap::new();
        for meta in &hc.shards {
            if verified.contains_key(&meta.node_id) {
                continue;
            }
            let recs = by_id.remove(&meta.node_id)?;
            let vs = VerifiedShard::verify(meta.node_id, recs)?;
            verified.insert(meta.node_id, vs);
        }
        Some(Self {
            manifest_tree_root: manifest.tree_root,
            manifest_hotcache_hash: manifest.hotcache_hash,
            hotcache: hc,
            shards: verified,
        })
    }

    /// Cryptographically verifies `hc` against `manifest` without preloading
    /// external shard bodies into RAM.
    ///
    /// Use [`Self::lookup_with`] and [`Self::prefix_scan_with`] to fetch and
    /// verify only the overlapping shards on demand, avoiding duplicating the
    /// entire catalog in memory.
    #[must_use]
    pub fn verify_header(manifest: &Manifest, hc: Hotcache) -> Option<Self> {
        if !verify_hotcache_against_manifest(manifest, &hc) {
            return None;
        }
        Some(Self {
            manifest_tree_root: manifest.tree_root,
            manifest_hotcache_hash: manifest.hotcache_hash,
            hotcache: hc,
            shards: BTreeMap::new(),
        })
    }

    /// Returns the authenticated `Manifest.tree_root` bound to this cache.
    #[must_use]
    pub const fn manifest_tree_root(&self) -> Digest {
        self.manifest_tree_root
    }

    /// Returns the authenticated `Manifest.hotcache_hash` bound to this cache.
    #[must_use]
    pub const fn manifest_hotcache_hash(&self) -> Digest {
        self.manifest_hotcache_hash
    }

    /// Returns the underlying verified [`Hotcache`].
    #[must_use]
    pub const fn hotcache(&self) -> &Hotcache {
        &self.hotcache
    }

    /// Returns the verified shard map keyed by shard `node_id`.
    #[must_use]
    pub const fn shards(&self) -> &BTreeMap<Digest, VerifiedShard> {
        &self.shards
    }

    /// Performs an authenticated point lookup for `(ns, key)` against
    /// `manifest` in `O(log S + log R)` with zero re-hashing.
    ///
    /// Returns `None` if `manifest` does not match this pre-verified snapshot's
    /// `(tree_root, hotcache_hash)` or if any invariant fails.
    #[must_use]
    pub fn lookup(&self, manifest: &Manifest, ns: &[u8], key: &[u8]) -> Option<Vec<Record>> {
        if manifest.tree_root != self.manifest_tree_root
            || manifest.hotcache_hash != self.manifest_hotcache_hash
        {
            return None;
        }
        if !self.hotcache.bloom_test(ns, key) {
            return Some(Vec::new());
        }

        let ck = composite_key(ns, key);
        let start = self
            .hotcache
            .shards
            .partition_point(|meta| meta.max_key.as_slice() < ck.as_slice());
        let mut out = Vec::new();
        for meta in &self.hotcache.shards[start..] {
            if meta.min_key.as_slice() > ck.as_slice() {
                break;
            }
            if !meta.contains(&ck) {
                continue;
            }
            let shard = self.shards.get(&meta.node_id)?;
            out.extend(lookup_records_sorted(shard.records(), ns, key));
        }
        if !is_canonical(&out) {
            return None;
        }
        Some(out)
    }

    /// Performs an authenticated point lookup for `(ns, key)` against
    /// `manifest`, serving from pre-verified shards when present and calling
    /// `fetch_shard` (and verifying via [`VerifiedShard::verify`]) on demand
    /// otherwise.
    ///
    /// Returns `None` if `manifest` does not match this pre-verified snapshot's
    /// `(tree_root, hotcache_hash)` or if any shard fails verification.
    #[must_use]
    pub fn lookup_with<F>(
        &self,
        manifest: &Manifest,
        mut fetch_shard: F,
        ns: &[u8],
        key: &[u8],
    ) -> Option<Vec<Record>>
    where
        F: FnMut(Digest) -> Option<Vec<Record>>,
    {
        if manifest.tree_root != self.manifest_tree_root
            || manifest.hotcache_hash != self.manifest_hotcache_hash
        {
            return None;
        }
        if !self.hotcache.bloom_test(ns, key) {
            return Some(Vec::new());
        }

        let ck = composite_key(ns, key);
        let start = self
            .hotcache
            .shards
            .partition_point(|meta| meta.max_key.as_slice() < ck.as_slice());
        let mut out = Vec::new();
        for meta in &self.hotcache.shards[start..] {
            if meta.min_key.as_slice() > ck.as_slice() {
                break;
            }
            if !meta.contains(&ck) {
                continue;
            }
            if let Some(shard) = self.shards.get(&meta.node_id) {
                out.extend(lookup_records_sorted(shard.records(), ns, key));
            } else {
                let raw = fetch_shard(meta.node_id)?;
                let verified = VerifiedShard::verify(meta.node_id, raw)?;
                out.extend(lookup_records_sorted(verified.records(), ns, key));
            }
        }
        if !is_canonical(&out) {
            return None;
        }
        Some(out)
    }

    /// Performs an authenticated prefix scan for `(ns, key_prefix)` against
    /// `manifest`, serving from pre-verified shards when present and calling
    /// `fetch_shard` (and verifying via [`VerifiedShard::verify`]) on demand
    /// otherwise.
    ///
    /// Never short-circuits on the point-lookup Bloom filter. Returns `None`
    /// if `manifest` does not match this pre-verified snapshot's
    /// `(tree_root, hotcache_hash)` or if any shard fails verification.
    #[must_use]
    pub fn prefix_scan_with<F>(
        &self,
        manifest: &Manifest,
        mut fetch_shard: F,
        ns: &[u8],
        key_prefix: &[u8],
    ) -> Option<Vec<Record>>
    where
        F: FnMut(Digest) -> Option<Vec<Record>>,
    {
        if manifest.tree_root != self.manifest_tree_root
            || manifest.hotcache_hash != self.manifest_hotcache_hash
        {
            return None;
        }

        let low = composite_key(ns, key_prefix);
        let start = self
            .hotcache
            .shards
            .partition_point(|meta| meta.max_key.as_slice() < low.as_slice());
        let mut out = Vec::new();
        for meta in &self.hotcache.shards[start..] {
            if meta.min_key.as_slice() > low.as_slice() && !meta.min_key.starts_with(&low) {
                break;
            }
            if !shard_overlaps_prefix(meta, ns, key_prefix) {
                continue;
            }
            if let Some(shard) = self.shards.get(&meta.node_id) {
                out.extend(prefix_scan_sorted(shard.records(), ns, key_prefix));
            } else {
                let raw = fetch_shard(meta.node_id)?;
                let verified = VerifiedShard::verify(meta.node_id, raw)?;
                out.extend(prefix_scan_sorted(verified.records(), ns, key_prefix));
            }
        }
        Some(out)
    }

    /// Performs an authenticated prefix scan for `(ns, key_prefix)` against
    /// `manifest` in `O(log S + K)` with zero re-hashing.
    ///
    /// Never short-circuits on the point-lookup Bloom filter. Returns `None`
    /// if `manifest` does not match this pre-verified snapshot's
    /// `(tree_root, hotcache_hash)`.
    #[must_use]
    pub fn prefix_scan(
        &self,
        manifest: &Manifest,
        ns: &[u8],
        key_prefix: &[u8],
    ) -> Option<Vec<Record>> {
        if manifest.tree_root != self.manifest_tree_root
            || manifest.hotcache_hash != self.manifest_hotcache_hash
        {
            return None;
        }

        let low = composite_key(ns, key_prefix);
        let start = self
            .hotcache
            .shards
            .partition_point(|meta| meta.max_key.as_slice() < low.as_slice());
        let mut out = Vec::new();
        for meta in &self.hotcache.shards[start..] {
            if meta.min_key.as_slice() > low.as_slice() && !meta.min_key.starts_with(&low) {
                break;
            }
            if !shard_overlaps_prefix(meta, ns, key_prefix) {
                continue;
            }
            let shard = self.shards.get(&meta.node_id)?;
            out.extend(prefix_scan_sorted(shard.records(), ns, key_prefix));
        }
        Some(out)
    }
}
