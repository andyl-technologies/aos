//! LSB-first Bloom bitsets and zero-trust L1 `Hotcache` lookup and prefix scan
//! (`Terrane.Multimap.Manifest`).
//!
//! # Wire layout
//!
//! ```text
//! hotcache = [bytes(root(32B)), [[bytes(k), bytes(nodeId(32B))], ...],
//!             [zone_shard_meta, ...], uint(bloomBits), bytes(packedBloom)]
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;

use crate::error::CatalogError;
use crate::multimap::{
    Manifest, Record, RecordKey, ZoneShardMeta, composite_key, is_canonical, is_valid_multimap,
    lookup_records_sorted, prefix_scan_sorted, prolly_leaf_shards, shard_digest, shard_tree_root,
    shards_ordered,
};
use crate::wal::{digest_from_cbor, domain_hash};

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
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`Hotcache`] from canonical CBOR bytes (`decodeHotcache`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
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
/// (`Terrane.Multimap.hotcacheDigest`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn hotcache_digest(hc: &Hotcache) -> Result<Digest, CatalogError> {
    let encoded = hc.encode()?;
    Ok(domain_hash(HOTCACHE_DOMAIN, &encoded))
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
    let keys: Vec<RecordKey> = records.iter().map(|r| r.rkey.clone()).collect();
    let bloom = build_bloom(bloom_bits, &keys);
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
