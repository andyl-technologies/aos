//! Pack directory Prolly index, pack location hints, and domain-isolated
//! content-verified object resolution (`Terrane.Multimap.Core`).
//!
//! # Wire layouts
//!
//! ```text
//! pack_location  = [0, domain, bytes(packId(32B)), bytes(nonce(16B))]
//!                | [1, domain, bytes(writer), bytes(packId(32B)), bytes(nonce(16B))]
//! pack_hint      = [pack_location, uint(offset), uint(len)]
//! pack_dir_entry = [pack_location, uint(offset), uint(len)]
//! pack_dir_shard = [[bytes(objId(32B)), pack_dir_entry], ...]
//! ```

use terrane_authz::token::{domain_from_cbor, domain_to_cbor};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, valid_writer_name};

use crate::error::CatalogError;
use crate::multimap::{MULTIMAP_NATURAL_LEVELS, MULTIMAP_SHARD_LIMIT, prolly_boundary, prolly_cut};
use crate::wal::{digest_from_cbor, domain_hash};

/// Domain-separation prefix for `pack-dir` Prolly leaf shards.
pub const PACK_DIR_SHARD_DOMAIN: &[u8] = b"terrane-pack-dir-shard-v1";

/// Domain-separation prefix for `pack-dir` Prolly inner nodes.
pub const PACK_DIR_INNER_DOMAIN: &[u8] = b"terrane-pack-dir-inner-v1";

/// Domain-separation prefix for `pack-dir` Prolly root nodes.
pub const PACK_DIR_ROOT_DOMAIN: &[u8] = b"terrane-pack-dir-root-v1";

/// Storage location of a pack holding an object (`Terrane.Multimap.PackLocation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackLocation {
    /// Main compacted pack under `<domain>/packs/<pack_id>-<nonce>`.
    Main {
        /// Owning disclosure domain.
        domain: Domain,
        /// 32-byte pack digest.
        pack_id: Digest,
        /// 16-byte upload nonce.
        nonce: Vec<u8>,
    },
    /// Writer-scoped WAL delta pack under `<domain>/wal/<writer>/packs/<pack_id>-<nonce>`.
    WalDelta {
        /// Owning disclosure domain.
        domain: Domain,
        /// Authenticated writer name.
        writer: Vec<u8>,
        /// 32-byte pack digest.
        pack_id: Digest,
        /// 16-byte upload nonce.
        nonce: Vec<u8>,
    },
}

impl PackLocation {
    /// Returns the disclosure domain that owns this pack.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::Main { domain, .. } | Self::WalDelta { domain, .. } => domain,
        }
    }

    /// Renders the canonical object-store key for this pack location, or `None`
    /// if any component fails key validation (`PackLocation.packKey`).
    #[must_use]
    pub fn pack_key(&self) -> Option<String> {
        match self {
            Self::Main {
                domain,
                pack_id,
                nonce,
            } => {
                let nonce_arr: [u8; NONCE_BYTES] = nonce.as_slice().try_into().ok()?;
                terrane_format::keys::StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack_id,
                    nonce: nonce_arr,
                }
                .render()
                .ok()
            }
            Self::WalDelta {
                domain,
                writer,
                pack_id,
                nonce,
            } => {
                let nonce_arr: [u8; NONCE_BYTES] = nonce.as_slice().try_into().ok()?;
                terrane_format::wal_keys::WalKey::DeltaPack {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack_id,
                    nonce: nonce_arr,
                }
                .render()
                .ok()
            }
        }
    }

    /// Returns whether this location satisfies all key and domain invariants
    /// (`PackLocation.isValid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Main { domain, nonce, .. } => domain.is_valid() && nonce.len() == NONCE_BYTES,
            Self::WalDelta {
                domain,
                writer,
                nonce,
                ..
            } => domain.is_valid() && valid_writer_name(writer) && nonce.len() == NONCE_BYTES,
        }
    }

    /// Converts this location into its canonical CBOR value (`packLocationLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        match self {
            Self::Main {
                domain,
                pack_id,
                nonce,
            } => CborValue::Array(vec![
                CborValue::Uint(0),
                domain_to_cbor(domain),
                CborValue::Bytes(pack_id.as_bytes().to_vec()),
                CborValue::Bytes(nonce.clone()),
            ]),
            Self::WalDelta {
                domain,
                writer,
                pack_id,
                nonce,
            } => CborValue::Array(vec![
                CborValue::Uint(1),
                domain_to_cbor(domain),
                CborValue::Bytes(writer.clone()),
                CborValue::Bytes(pack_id.as_bytes().to_vec()),
                CborValue::Bytes(nonce.clone()),
            ]),
        }
    }

    /// Decodes a [`PackLocation`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "pack_location",
        })?;
        match items {
            [CborValue::Uint(0), dom_v, pid_v, CborValue::Bytes(nonce)] => {
                if nonce.len() != NONCE_BYTES {
                    return Err(CatalogError::MalformedValue {
                        kind: "pack_location",
                    });
                }
                let domain = domain_from_cbor(dom_v)?;
                let pack_id = digest_from_cbor(pid_v, "pack_location")?;
                Ok(Self::Main {
                    domain,
                    pack_id,
                    nonce: nonce.clone(),
                })
            }
            [
                CborValue::Uint(1),
                dom_v,
                CborValue::Bytes(writer),
                pid_v,
                CborValue::Bytes(nonce),
            ] => {
                if !valid_writer_name(writer) || nonce.len() != NONCE_BYTES {
                    return Err(CatalogError::MalformedValue {
                        kind: "pack_location",
                    });
                }
                let domain = domain_from_cbor(dom_v)?;
                let pack_id = digest_from_cbor(pid_v, "pack_location")?;
                Ok(Self::WalDelta {
                    domain,
                    writer: writer.clone(),
                    pack_id,
                    nonce: nonce.clone(),
                })
            }
            _ => Err(CatalogError::InvalidLayout {
                kind: "pack_location",
            }),
        }
    }
}

/// Byte-range hint pointing to an object inside a pack (`Terrane.Multimap.PackHint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackHint {
    /// Pack storage location.
    pub location: PackLocation,
    /// Byte offset within the pack.
    pub offset: u64,
    /// Byte length of the encoded object.
    pub len: u64,
}

impl PackHint {
    /// Converts this hint into its canonical 3-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.location.to_cbor(),
            CborValue::Uint(self.offset),
            CborValue::Uint(self.len),
        ])
    }

    /// Decodes a [`PackHint`] from canonical 3-item CBOR (`packHintLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "pack_hint" })?;
        if items.len() != 3 {
            return Err(CatalogError::InvalidLayout { kind: "pack_hint" });
        }
        let location = PackLocation::from_cbor(&items[0])?;
        let offset = items[1]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "pack_hint" })?;
        let len = items[2]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "pack_hint" })?;
        Ok(Self {
            location,
            offset,
            len,
        })
    }

    /// Encodes this hint into canonical CBOR bytes (`encodePackHint`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`PackHint`] from canonical CBOR bytes (`decodePackHint`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }
}

/// Entry stored inside the L1 `pack-dir` Prolly index (`Terrane.Multimap.PackDirEntry`).
pub type PackDirEntry = PackHint;

/// Zone-map metadata for one `pack-dir` Prolly leaf shard
/// (`Terrane.Multimap.PackDirShardMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackDirShardMeta {
    /// Minimum 32-byte object digest in this shard.
    pub min_id: Digest,
    /// Maximum 32-byte object digest in this shard.
    pub max_id: Digest,
    /// Content-addressed [`pack_dir_shard_digest`] of this shard.
    pub node_id: Digest,
}

impl PackDirShardMeta {
    /// Converts this shard metadata into its canonical 3-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.min_id.as_bytes().to_vec()),
            CborValue::Bytes(self.max_id.as_bytes().to_vec()),
            CborValue::Bytes(self.node_id.as_bytes().to_vec()),
        ])
    }

    /// Decodes a [`PackDirShardMeta`] from canonical 3-item CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on malformed input.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "pack_dir_shard_meta",
        })?;
        if items.len() != 3 {
            return Err(CatalogError::InvalidLayout {
                kind: "pack_dir_shard_meta",
            });
        }
        Ok(Self {
            min_id: digest_from_cbor(&items[0], "pack_dir_shard_meta")?,
            max_id: digest_from_cbor(&items[1], "pack_dir_shard_meta")?,
            node_id: digest_from_cbor(&items[2], "pack_dir_shard_meta")?,
        })
    }
}

/// Encodes a `pack-dir` shard index (`&[PackDirShardMeta]`) into canonical CBOR
/// (`packDirIndexLayout.encode`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn encode_pack_dir_index(metas: &[PackDirShardMeta]) -> Result<Vec<u8>, CatalogError> {
    let items: Vec<CborValue> = metas.iter().map(PackDirShardMeta::to_cbor).collect();
    Ok(cbor_encode(&CborValue::Array(items))?)
}

/// Decodes a `pack-dir` shard index (`Vec<PackDirShardMeta>`) from canonical CBOR
/// (`packDirIndexLayout.decode`).
///
/// # Errors
///
/// Returns [`CatalogError`] on invalid CBOR or layout.
pub fn decode_pack_dir_index(bytes: &[u8]) -> Result<Vec<PackDirShardMeta>, CatalogError> {
    let val = cbor_decode(bytes)?;
    let items = val.as_array().ok_or(CatalogError::InvalidLayout {
        kind: "pack_dir_index",
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(PackDirShardMeta::from_cbor(item)?);
    }
    Ok(out)
}

/// Returns whether `rows` is strictly sorted by ascending object digest
/// (`Terrane.Multimap.packDirCanonical`).
#[must_use]
pub fn is_pack_dir_canonical(rows: &[(Digest, PackDirEntry)]) -> bool {
    rows.windows(2)
        .all(|w| w[0].0.as_bytes() < w[1].0.as_bytes())
}

/// Canonicalizes `pack-dir` rows by sorting strictly ascending on object digest,
/// keeping the last-inserted entry on duplicate digests (`Terrane.Multimap.normalizePackDir`).
#[must_use]
pub fn normalize_pack_dir(rows: &[(Digest, PackDirEntry)]) -> Vec<(Digest, PackDirEntry)> {
    let mut out: Vec<(Digest, PackDirEntry)> = Vec::with_capacity(rows.len());
    for (id, entry) in rows {
        match out.binary_search_by_key(id, |(k, _)| *k) {
            Ok(idx) => out[idx].1 = entry.clone(),
            Err(idx) => out.insert(idx, (*id, entry.clone())),
        }
    }
    out
}

/// Encodes a `pack-dir` Prolly leaf shard into canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn encode_pack_dir_shard(rows: &[(Digest, PackDirEntry)]) -> Result<Vec<u8>, CatalogError> {
    let items: Vec<CborValue> = rows
        .iter()
        .map(|(id, entry)| {
            CborValue::Array(vec![
                CborValue::Bytes(id.as_bytes().to_vec()),
                entry.to_cbor(),
            ])
        })
        .collect();
    Ok(cbor_encode(&CborValue::Array(items))?)
}

/// Decodes a `pack-dir` Prolly leaf shard from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`CatalogError`] on invalid CBOR or row layout.
pub fn decode_pack_dir_shard(bytes: &[u8]) -> Result<Vec<(Digest, PackDirEntry)>, CatalogError> {
    let val = cbor_decode(bytes)?;
    let items = val.as_array().ok_or(CatalogError::InvalidLayout {
        kind: "pack_dir_shard",
    })?;
    let mut out = Vec::with_capacity(items.len());
    for row in items {
        let pair = row.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "pack_dir_row",
        })?;
        if pair.len() != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "pack_dir_row",
            });
        }
        let id = digest_from_cbor(&pair[0], "pack_dir_row")?;
        let entry = PackDirEntry::from_cbor(&pair[1])?;
        out.push((id, entry));
    }
    Ok(out)
}

/// Computes the content-addressed BLAKE3 digest of a `pack-dir` leaf shard.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn pack_dir_shard_digest(rows: &[(Digest, PackDirEntry)]) -> Result<Digest, CatalogError> {
    let encoded = encode_pack_dir_shard(rows)?;
    Ok(domain_hash(PACK_DIR_SHARD_DOMAIN, &encoded))
}

/// Canonical `pack-dir` leaf shard entries sorted by object digest.
pub type PackDirShard = Vec<(Digest, PackDirEntry)>;

/// Splits a canonical `pack-dir` into Prolly leaf shards (`Terrane.Multimap.prollyPackDirShards`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if shard digest computation fails.
pub fn prolly_pack_dir_shards(
    rows: &[(Digest, PackDirEntry)],
) -> Result<Vec<(PackDirShardMeta, PackDirShard)>, CatalogError> {
    let chunks = prolly_cut(
        MULTIMAP_SHARD_LIMIT,
        |row: &(Digest, PackDirEntry)| prolly_boundary(0, row.0.as_bytes()),
        rows,
    );
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        if let (Some(first), Some(last)) = (chunk.first(), chunk.last()) {
            let mut min_id = first.0;
            let mut max_id = last.0;
            for (id, _) in &chunk {
                if *id < min_id {
                    min_id = *id;
                }
                if *id > max_id {
                    max_id = *id;
                }
            }
            let node_id = pack_dir_shard_digest(&chunk)?;
            out.push((
                PackDirShardMeta {
                    min_id,
                    max_id,
                    node_id,
                },
                chunk,
            ));
        }
    }
    Ok(out)
}

fn hash_pack_dir_inner(
    domain: &[u8],
    level: u64,
    children: &[(Digest, Digest)],
) -> Result<Digest, CatalogError> {
    let child_vals: Vec<CborValue> = children
        .iter()
        .map(|(k, d)| {
            CborValue::Array(vec![
                CborValue::Bytes(k.as_bytes().to_vec()),
                CborValue::Bytes(d.as_bytes().to_vec()),
            ])
        })
        .collect();
    let encoded = cbor_encode(&CborValue::Array(vec![
        CborValue::Uint(level),
        CborValue::Array(child_vals),
    ]))?;
    Ok(domain_hash(domain, &encoded))
}

/// Computes the canonical Prolly Merkle root over `pack-dir` shard metadata
/// (`Terrane.Multimap.packDirTreeRoot`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn pack_dir_tree_root(shards: &[PackDirShardMeta]) -> Result<Digest, CatalogError> {
    if shards.is_empty() {
        let encoded = cbor_encode(&CborValue::Array(vec![
            CborValue::Uint(0),
            CborValue::Array(Vec::new()),
        ]))?;
        return Ok(domain_hash(PACK_DIR_ROOT_DOMAIN, &encoded));
    }

    let leaf_chunks = prolly_cut(
        MULTIMAP_SHARD_LIMIT,
        |z: &PackDirShardMeta| prolly_boundary(1, z.max_id.as_bytes()),
        shards,
    );
    if leaf_chunks.len() == 1 {
        let children: Vec<(Digest, Digest)> = leaf_chunks[0]
            .iter()
            .map(|z| (z.max_id, z.node_id))
            .collect();
        return hash_pack_dir_inner(PACK_DIR_ROOT_DOMAIN, 1, &children);
    }

    let mut cur_nodes: Vec<(Digest, Digest)> = Vec::with_capacity(leaf_chunks.len());
    for chunk in &leaf_chunks {
        let children: Vec<(Digest, Digest)> = chunk.iter().map(|z| (z.max_id, z.node_id)).collect();
        if let Some(last) = chunk.last() {
            let digest = hash_pack_dir_inner(PACK_DIR_INNER_DOMAIN, 1, &children)?;
            cur_nodes.push((last.max_id, digest));
        }
    }

    let mut level: u64 = 2;
    let max_steps = usize::from(MULTIMAP_NATURAL_LEVELS) + shards.len().min(128);
    for _ in 0..max_steps {
        if cur_nodes.len() <= 1 {
            break;
        }
        let level_u8 = u8::try_from(level).unwrap_or(u8::MAX);
        let chunks = prolly_cut(
            MULTIMAP_SHARD_LIMIT,
            |node: &(Digest, Digest)| {
                if level <= u64::from(MULTIMAP_NATURAL_LEVELS) {
                    prolly_boundary(level_u8, node.0.as_bytes())
                } else {
                    false
                }
            },
            &cur_nodes,
        );
        if chunks.len() == 1 {
            return hash_pack_dir_inner(PACK_DIR_ROOT_DOMAIN, level, &chunks[0]);
        }
        let mut next_nodes = Vec::with_capacity(chunks.len());
        for chunk in &chunks {
            if let Some(last) = chunk.last() {
                let digest = hash_pack_dir_inner(PACK_DIR_INNER_DOMAIN, level, chunk)?;
                next_nodes.push((last.0, digest));
            }
        }
        cur_nodes = next_nodes;
        level = level.saturating_add(1);
    }

    if cur_nodes.len() == 1 {
        Ok(cur_nodes[0].1)
    } else {
        hash_pack_dir_inner(PACK_DIR_ROOT_DOMAIN, level, &cur_nodes)
    }
}

/// Authenticates a `pack-dir` shard against `expected_root` and looks up
/// `obj_id` (`Terrane.Multimap.lookupPackDirShard`).
#[must_use]
pub fn lookup_pack_dir_shard<F>(
    expected_root: Digest,
    shards: &[PackDirShardMeta],
    mut fetch_shard: F,
    obj_id: Digest,
) -> Option<Option<PackDirEntry>>
where
    F: FnMut(Digest) -> Option<Vec<(Digest, PackDirEntry)>>,
{
    if pack_dir_tree_root(shards).ok()? != expected_root {
        return None;
    }
    let meta = match shards
        .iter()
        .find(|z| obj_id >= z.min_id && obj_id <= z.max_id)
    {
        Some(m) => m,
        None => return Some(None),
    };
    let rows = fetch_shard(meta.node_id)?;
    if pack_dir_shard_digest(&rows).ok()? != meta.node_id {
        return None;
    }
    Some(
        rows.into_iter()
            .find(|(id, _)| *id == obj_id)
            .map(|(_, e)| e),
    )
}

/// Resolves an object by content digest through a fast-path [`PackHint`] with
/// fallback to a [`PackDirEntry`], enforcing `PackLocation::is_valid`,
/// [`Domain::may_reference`] domain isolation, and content digest verification
/// (`Terrane.Multimap.resolveObject`).
#[must_use]
pub fn resolve_object<F, H>(
    reader_domain: &Domain,
    expected_id: Digest,
    hint: Option<&PackHint>,
    fallback: Option<&PackDirEntry>,
    mut fetch_pack_range: F,
    mut verify_digest: H,
) -> Option<Vec<u8>>
where
    F: FnMut(&PackLocation, u64, u64) -> Option<Vec<u8>>,
    H: FnMut(&[u8]) -> Digest,
{
    let try_one = |entry: &PackHint, fetch: &mut F, verify: &mut H| -> Option<Vec<u8>> {
        if !entry.location.is_valid() || !reader_domain.may_reference(entry.location.domain()) {
            return None;
        }
        let bytes = fetch(&entry.location, entry.offset, entry.len)?;
        (verify(&bytes) == expected_id).then_some(bytes)
    };
    if let Some(h) = hint
        && let Some(bytes) = try_one(h, &mut fetch_pack_range, &mut verify_digest)
    {
        return Some(bytes);
    }
    fallback.and_then(|fb| try_one(fb, &mut fetch_pack_range, &mut verify_digest))
}
