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
use terrane_cbor::{CborValue, Decoder, Encoder};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, valid_writer_name};

use crate::error::CatalogError;
use crate::multimap::{MULTIMAP_SHARD_LIMIT, prolly_boundary, prolly_cut};
use crate::wal::{
    CborHashWriter, digest_from_cbor, map_cbor_err, read_digest_cbor, read_domain_cbor,
    write_domain_cbor,
};

/// Domain-separation prefix for `pack-dir` Prolly leaf shards.
pub const PACK_DIR_SHARD_DOMAIN: &[u8] = b"terrane-pack-dir-shard-v1";

/// Domain-separation prefix for `pack-dir` Prolly inner nodes.
pub const PACK_DIR_INNER_DOMAIN: &[u8] = b"terrane-pack-dir-inner-v1";

/// Domain-separation prefix for `pack-dir` Prolly root nodes.
pub const PACK_DIR_ROOT_DOMAIN: &[u8] = b"terrane-pack-dir-root-v1";

/// Storage location of a pack holding an object (`Terrane.Multimap.PackLocation`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
        let mut enc = Encoder::with_capacity(96);
        write_pack_hint_cbor(&mut enc, self)?;
        Ok(enc.into_bytes())
    }

    /// Decodes a [`PackHint`] from canonical CBOR bytes (`decodePackHint`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let mut dec = Decoder::new(bytes);
        let hint = read_pack_hint_cbor(&mut dec)?;
        dec.finish().map_err(|e| map_cbor_err(e, "pack_hint"))?;
        Ok(hint)
    }
}

fn write_pack_location_cbor(enc: &mut Encoder, loc: &PackLocation) -> Result<(), CatalogError> {
    match loc {
        PackLocation::Main {
            domain,
            pack_id,
            nonce,
        } => {
            enc.write_array_header(4);
            enc.write_uint(0);
            write_domain_cbor(enc, domain)?;
            enc.write_bytes(pack_id.as_bytes());
            enc.write_bytes(nonce);
        }
        PackLocation::WalDelta {
            domain,
            writer,
            pack_id,
            nonce,
        } => {
            enc.write_array_header(5);
            enc.write_uint(1);
            write_domain_cbor(enc, domain)?;
            enc.write_bytes(writer);
            enc.write_bytes(pack_id.as_bytes());
            enc.write_bytes(nonce);
        }
    }
    Ok(())
}

fn read_pack_location_cbor(dec: &mut Decoder<'_>) -> Result<PackLocation, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "pack_location"))?;
    if len == 0 {
        return Err(CatalogError::InvalidLayout {
            kind: "pack_location",
        });
    }
    let tag = dec
        .read_uint()
        .map_err(|e| map_cbor_err(e, "pack_location"))?;
    match (tag, len) {
        (0, 4) => {
            let domain = read_domain_cbor(dec, "pack_location")?;
            let pack_id = read_digest_cbor(dec, "pack_location")?;
            let nonce = dec
                .read_bytes_borrowed()
                .map_err(|e| map_cbor_err(e, "pack_location"))?;
            if nonce.len() != NONCE_BYTES {
                return Err(CatalogError::MalformedValue {
                    kind: "pack_location",
                });
            }
            Ok(PackLocation::Main {
                domain,
                pack_id,
                nonce: nonce.to_vec(),
            })
        }
        (1, 5) => {
            let domain = read_domain_cbor(dec, "pack_location")?;
            let writer = dec
                .read_bytes_borrowed()
                .map_err(|e| map_cbor_err(e, "pack_location"))?;
            let pack_id = read_digest_cbor(dec, "pack_location")?;
            let nonce = dec
                .read_bytes_borrowed()
                .map_err(|e| map_cbor_err(e, "pack_location"))?;
            if !valid_writer_name(writer) || nonce.len() != NONCE_BYTES {
                return Err(CatalogError::MalformedValue {
                    kind: "pack_location",
                });
            }
            Ok(PackLocation::WalDelta {
                domain,
                writer: writer.to_vec(),
                pack_id,
                nonce: nonce.to_vec(),
            })
        }
        _ => Err(CatalogError::InvalidLayout {
            kind: "pack_location",
        }),
    }
}

fn write_pack_hint_cbor(enc: &mut Encoder, hint: &PackHint) -> Result<(), CatalogError> {
    enc.write_array_header(3);
    write_pack_location_cbor(enc, &hint.location)?;
    enc.write_uint(hint.offset);
    enc.write_uint(hint.len);
    Ok(())
}

fn read_pack_hint_cbor(dec: &mut Decoder<'_>) -> Result<PackHint, CatalogError> {
    let len = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "pack_hint"))?;
    if len != 3 {
        return Err(CatalogError::InvalidLayout { kind: "pack_hint" });
    }
    let location = read_pack_location_cbor(dec)?;
    let offset = dec.read_uint().map_err(|e| map_cbor_err(e, "pack_hint"))?;
    let entry_len = dec.read_uint().map_err(|e| map_cbor_err(e, "pack_hint"))?;
    Ok(PackHint {
        location,
        offset,
        len: entry_len,
    })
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
    /// Number of `(obj_id, PackDirEntry)` rows in this shard.
    pub row_count: u64,
}

impl PackDirShardMeta {
    /// Converts this shard metadata into its canonical 4-item [`CborValue`]
    /// (`packDirShardMetaToValue`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.min_id.as_bytes().to_vec()),
            CborValue::Bytes(self.max_id.as_bytes().to_vec()),
            CborValue::Bytes(self.node_id.as_bytes().to_vec()),
            CborValue::Uint(self.row_count),
        ])
    }

    /// Decodes a [`PackDirShardMeta`] from canonical 4-item CBOR
    /// (`packDirShardMetaFromValue`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on malformed input.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "pack_dir_shard_meta",
        })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidLayout {
                kind: "pack_dir_shard_meta",
            });
        }
        let row_count = items[3].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "pack_dir_shard_meta",
        })?;
        Ok(Self {
            min_id: digest_from_cbor(&items[0], "pack_dir_shard_meta")?,
            max_id: digest_from_cbor(&items[1], "pack_dir_shard_meta")?,
            node_id: digest_from_cbor(&items[2], "pack_dir_shard_meta")?,
            row_count,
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
    let mut enc = Encoder::with_capacity(8 + metas.len().saturating_mul(112));
    enc.write_array_header(metas.len() as u64);
    for meta in metas {
        enc.write_array_header(4);
        enc.write_bytes(meta.min_id.as_bytes());
        enc.write_bytes(meta.max_id.as_bytes());
        enc.write_bytes(meta.node_id.as_bytes());
        enc.write_uint(meta.row_count);
    }
    Ok(enc.into_bytes())
}

/// Decodes a `pack-dir` shard index (`Vec<PackDirShardMeta>`) from canonical CBOR
/// (`packDirIndexLayout.decode`).
///
/// # Errors
///
/// Returns [`CatalogError`] on invalid CBOR or layout.
pub fn decode_pack_dir_index(bytes: &[u8]) -> Result<Vec<PackDirShardMeta>, CatalogError> {
    let mut dec = Decoder::new(bytes);
    let count = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "pack_dir_index"))?;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "pack_dir_shard_meta"))?;
        if len != 4 {
            return Err(CatalogError::InvalidLayout {
                kind: "pack_dir_shard_meta",
            });
        }
        let min_id = read_digest_cbor(&mut dec, "pack_dir_shard_meta")?;
        let max_id = read_digest_cbor(&mut dec, "pack_dir_shard_meta")?;
        let node_id = read_digest_cbor(&mut dec, "pack_dir_shard_meta")?;
        let row_count = dec
            .read_uint()
            .map_err(|e| map_cbor_err(e, "pack_dir_shard_meta"))?;
        out.push(PackDirShardMeta {
            min_id,
            max_id,
            node_id,
            row_count,
        });
    }
    dec.finish()
        .map_err(|e| map_cbor_err(e, "pack_dir_index"))?;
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
    // Sort `(digest, original_index)` in `O(M log M)` ascending by digest and
    // descending by original index so `dedup_by` retains the last-inserted row
    // for every duplicate digest without cloning overwritten entries.
    let mut order: Vec<(Digest, usize)> = rows
        .iter()
        .enumerate()
        .map(|(idx, (id, _))| (*id, idx))
        .collect();
    order.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    order.dedup_by(|a, b| a.0 == b.0);
    order
        .into_iter()
        .map(|(id, idx)| (id, rows[idx].1.clone()))
        .collect()
}

/// Encodes a `pack-dir` Prolly leaf shard into canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn encode_pack_dir_shard(rows: &[(Digest, PackDirEntry)]) -> Result<Vec<u8>, CatalogError> {
    let mut enc = Encoder::with_capacity(8 + rows.len().saturating_mul(112));
    enc.write_array_header(rows.len() as u64);
    for (id, entry) in rows {
        enc.write_array_header(2);
        enc.write_bytes(id.as_bytes());
        write_pack_hint_cbor(&mut enc, entry)?;
    }
    Ok(enc.into_bytes())
}

/// Decodes a `pack-dir` Prolly leaf shard from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`CatalogError`] on invalid CBOR or row layout.
pub fn decode_pack_dir_shard(bytes: &[u8]) -> Result<Vec<(Digest, PackDirEntry)>, CatalogError> {
    let mut dec = Decoder::new(bytes);
    let count = dec
        .read_array_len()
        .map_err(|e| map_cbor_err(e, "pack_dir_shard"))?;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let pair_len = dec
            .read_array_len()
            .map_err(|e| map_cbor_err(e, "pack_dir_row"))?;
        if pair_len != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "pack_dir_row",
            });
        }
        let id = read_digest_cbor(&mut dec, "pack_dir_row")?;
        let entry = read_pack_hint_cbor(&mut dec)?;
        out.push((id, entry));
    }
    dec.finish()
        .map_err(|e| map_cbor_err(e, "pack_dir_shard"))?;
    Ok(out)
}

fn hash_pack_hint_cbor(hw: &mut CborHashWriter, hint: &PackHint) -> Result<(), CatalogError> {
    hw.write_array_header(3);
    match &hint.location {
        PackLocation::Main {
            domain,
            pack_id,
            nonce,
        } => {
            hw.write_array_header(4);
            hw.write_uint(0);
            hw.write_domain(domain)?;
            hw.write_bytes(pack_id.as_bytes());
            hw.write_bytes(nonce);
        }
        PackLocation::WalDelta {
            domain,
            writer,
            pack_id,
            nonce,
        } => {
            hw.write_array_header(5);
            hw.write_uint(1);
            hw.write_domain(domain)?;
            hw.write_bytes(writer);
            hw.write_bytes(pack_id.as_bytes());
            hw.write_bytes(nonce);
        }
    }
    hw.write_uint(hint.offset);
    hw.write_uint(hint.len);
    Ok(())
}

/// Computes the content-addressed BLAKE3 digest of a `pack-dir` leaf shard by
/// streaming CBOR directly into BLAKE3 with zero heap allocations.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn pack_dir_shard_digest(rows: &[(Digest, PackDirEntry)]) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(PACK_DIR_SHARD_DOMAIN);
    hw.write_array_header(rows.len() as u64);
    for (id, entry) in rows {
        hw.write_array_header(2);
        hw.write_bytes(id.as_bytes());
        hash_pack_hint_cbor(&mut hw, entry)?;
    }
    Ok(hw.finalize())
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
            let row_count = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            out.push((
                PackDirShardMeta {
                    min_id,
                    max_id,
                    node_id,
                    row_count,
                },
                chunk,
            ));
        }
    }
    Ok(out)
}

/// Computes the canonical root digest over a `pack-dir` shard metadata index
/// (`Terrane.Multimap.packDirIndexRootWith` / `packDirTreeRoot`).
///
/// Authenticates every `(min_id, max_id, node_id, row_count)` tuple directly
/// via `BLAKE3(PACK_DIR_ROOT_DOMAIN || 0x00 || packDirIndexLayout.encode(shards))`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
pub fn pack_dir_tree_root(shards: &[PackDirShardMeta]) -> Result<Digest, CatalogError> {
    let mut hw = CborHashWriter::new(PACK_DIR_ROOT_DOMAIN);
    hw.write_array_header(shards.len() as u64);
    for meta in shards {
        hw.write_array_header(4);
        hw.write_bytes(meta.min_id.as_bytes());
        hw.write_bytes(meta.max_id.as_bytes());
        hw.write_bytes(meta.node_id.as_bytes());
        hw.write_uint(meta.row_count);
    }
    Ok(hw.finalize())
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
