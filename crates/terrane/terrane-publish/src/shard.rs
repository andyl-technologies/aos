//! Bounded multi-pack sharding separating data (chunks) from metadata
//! (manifests, nodes, commits) with non-reusable 16-byte upload nonces.

use std::collections::BTreeSet;

use bytes::Bytes;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::keys::NONCE_BYTES;
use terrane_pack::{
    FRAME_HEADER_SIZE, PACK_HEADER_SIZE, PACK_SIZE_LIMIT, PackBody, PackBuilder, PackCodec,
    PackFlag, PackIndex, PackRefusal, SEAL_AT, ZstdCodec, encode_index, index_of,
};
use terrane_store::NonceSource;

use crate::error::PublishError;

/// One verified content-addressed object ready to be sharded into a pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishObject {
    /// Object kind (`Chunk`, `Manifest`, `Node`, or `Commit`).
    pub kind: Kind,
    /// Verified content digest (`object_id(kind, &body)`).
    pub id: Digest,
    /// Uncompressed canonical object bytes.
    pub body: Vec<u8>,
}

impl PublishObject {
    /// Constructs a [`PublishObject`] by computing its canonical [`object_id`].
    #[must_use]
    pub fn new(kind: Kind, body: Vec<u8>) -> Self {
        let id = object_id(kind, &body);
        Self { kind, id, body }
    }

    /// Returns whether this object is file data (`Kind::Chunk`) rather than
    /// tree/history metadata.
    #[must_use]
    pub const fn is_data(&self) -> bool {
        matches!(self.kind, Kind::Chunk)
    }
}

/// One sealed pack and its sibling index ready to upload under a fresh
/// non-reusable 16-byte nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPack {
    /// Pack class (`Data` for chunks, `Metadata` for manifests/nodes/commits).
    pub flag: PackFlag,
    /// Content-addressed pack digest (`object_id(Kind::Pack, &pack_bytes)`).
    pub pack_id: Digest,
    /// Fresh 16-byte random upload nonce (`<id>-<nonce>.pack` / `.idx`).
    pub nonce: [u8; NONCE_BYTES],
    /// Canonical encoded pack bytes.
    pub pack_bytes: Bytes,
    /// Decoded sibling pack index.
    pub index: PackIndex,
    /// Canonical encoded sibling pack index bytes.
    pub index_bytes: Bytes,
    /// Object identifiers contained in this pack.
    pub members: Vec<Digest>,
}

/// Default pack sealing threshold (`32 MiB`, matching `terrane_pack::SEAL_AT`).
pub const DEFAULT_SEAL_AT: u64 = SEAL_AT;

fn seal_builder(
    builder: PackBuilder,
    flag: PackFlag,
    nonces: &dyn NonceSource,
) -> Result<PlannedPack, PublishError> {
    let pack_vec = builder.close()?;
    let pack_id = object_id(Kind::Pack, &pack_vec);
    let index = index_of(&pack_vec)?;
    let index_vec = encode_index(&index)?;
    let members: Vec<Digest> = index.rows.iter().map(|row| row.id).collect();
    let nonce = nonces.next_nonce()?;

    Ok(PlannedPack {
        flag,
        pack_id,
        nonce,
        pack_bytes: Bytes::from(pack_vec),
        index,
        index_bytes: Bytes::from(index_vec),
        members,
    })
}

fn encode_object_body(
    obj: &PublishObject,
    codec: Option<&dyn ZstdCodec>,
) -> Result<PackBody, PublishError> {
    if object_id(obj.kind, &obj.body) != obj.id {
        return Err(PublishError::InvalidObject {
            id: obj.id.to_string(),
        });
    }

    if let Some(zstd) = codec
        && let Ok(compressed) = zstd.compress(&obj.body)
        && compressed.len() < obj.body.len()
    {
        return Ok(PackBody {
            kind: obj.kind,
            id: obj.id,
            codec: PackCodec::Zstd,
            stored: compressed,
        });
    }

    Ok(PackBody {
        kind: obj.kind,
        id: obj.id,
        codec: PackCodec::Raw,
        stored: obj.body.clone(),
    })
}

/// Computes the exact wire byte footprint of a single pack frame
/// (`FRAME_HEADER_SIZE + stored_len`).
#[must_use]
const fn frame_wire_bytes(stored_len: u64) -> Option<u64> {
    (FRAME_HEADER_SIZE as u64).checked_add(stored_len)
}

fn shard_class_with_limit(
    objects: &[&PublishObject],
    flag: PackFlag,
    seal_at: u64,
    pack_size_limit: u64,
    nonces: &dyn NonceSource,
    codec: Option<&dyn ZstdCodec>,
) -> Result<Vec<PlannedPack>, PublishError> {
    if objects.is_empty() {
        return Ok(Vec::new());
    }

    let threshold = seal_at.max(1);
    let header_bytes = PACK_HEADER_SIZE as u64;
    let mut packs = Vec::new();
    let mut builder = PackBuilder::new();
    let mut encoded_size = header_bytes;

    for obj in objects {
        let body = encode_object_body(obj, codec)?;
        let stored_len = u64::try_from(body.stored.len()).unwrap_or(u64::MAX);
        let frame_bytes = frame_wire_bytes(stored_len).ok_or(PackRefusal::Malformed)?;

        if header_bytes.saturating_add(frame_bytes) >= pack_size_limit {
            return Err(PublishError::Pack(PackRefusal::Malformed));
        }

        let next_stored = builder.stored_size().saturating_add(stored_len);
        let next_encoded = encoded_size.saturating_add(frame_bytes);
        if !builder.is_empty() && (next_stored > threshold || next_encoded >= pack_size_limit) {
            let sealed = seal_builder(builder, flag, nonces)?;
            packs.push(sealed);
            builder = PackBuilder::new();
            encoded_size = header_bytes;
        }

        builder.add(body)?;
        encoded_size = encoded_size.saturating_add(frame_bytes);

        if builder.stored_size() >= threshold
            || encoded_size.saturating_add(FRAME_HEADER_SIZE as u64) >= pack_size_limit
        {
            let sealed = seal_builder(builder, flag, nonces)?;
            packs.push(sealed);
            builder = PackBuilder::new();
            encoded_size = header_bytes;
        }
    }

    if !builder.is_empty() {
        packs.push(seal_builder(builder, flag, nonces)?);
    }

    Ok(packs)
}

/// Shards missing objects into bounded data (`PackFlag::Data`) and metadata
/// (`PackFlag::Metadata`) packs using uncompressed raw frames (`PackCodec::Raw`),
/// each sealed at `seal_at` stored bytes (defaulting to [`DEFAULT_SEAL_AT`] =
/// 32 MiB) and strictly bounded below `PACK_SIZE_LIMIT` (`2^32` bytes including
/// `PACK_HEADER_SIZE` and per-frame `FRAME_HEADER_SIZE` overhead).
///
/// Objects whose digest is already in `present` are skipped. Data packs are
/// returned before metadata packs so history/tree metadata always lands after
/// or alongside its chunks and never mixes chunk bytes into metadata packs.
///
/// # Errors
///
/// Returns [`PublishError`] if any object fails digest verification, has a
/// non-storable kind, fails pack framing, or if nonce generation fails.
pub fn shard_objects(
    objects: &[PublishObject],
    present: &BTreeSet<Digest>,
    seal_at: u64,
    nonces: &dyn NonceSource,
) -> Result<Vec<PlannedPack>, PublishError> {
    shard_objects_with_codec(objects, present, seal_at, nonces, None)
}

/// Shards missing objects into bounded data and metadata packs with optional
/// zstd compression.
///
/// When `codec` is `Some`, each object is compressed and stored as
/// [`PackCodec::Zstd`] only when the compressed payload is strictly smaller
/// than the raw bytes; incompressible objects remain [`PackCodec::Raw`].
/// Every pack accounts for `PACK_HEADER_SIZE (8)` plus `FRAME_HEADER_SIZE (38)`
/// per frame against `PACK_SIZE_LIMIT (2^32)`.
///
/// # Errors
///
/// Returns [`PublishError`] if any object fails digest verification, has a
/// non-storable kind, exceeds `PACK_SIZE_LIMIT`, fails pack framing, or if
/// nonce generation fails.
pub fn shard_objects_with_codec(
    objects: &[PublishObject],
    present: &BTreeSet<Digest>,
    seal_at: u64,
    nonces: &dyn NonceSource,
    codec: Option<&dyn ZstdCodec>,
) -> Result<Vec<PlannedPack>, PublishError> {
    let mut seen: BTreeSet<(Kind, Digest)> = BTreeSet::new();
    let mut data_objs = Vec::new();
    let mut meta_objs = Vec::new();

    for obj in objects {
        if present.contains(&obj.id) || !seen.insert((obj.kind, obj.id)) {
            continue;
        }
        if obj.is_data() {
            data_objs.push(obj);
        } else {
            meta_objs.push(obj);
        }
    }

    let mut planned = shard_class_with_limit(
        &data_objs,
        PackFlag::Data,
        seal_at,
        PACK_SIZE_LIMIT,
        nonces,
        codec,
    )?;
    let meta_packs = shard_class_with_limit(
        &meta_objs,
        PackFlag::Metadata,
        seal_at,
        PACK_SIZE_LIMIT,
        nonces,
        codec,
    )?;
    planned.extend(meta_packs);
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use terrane_store::CounterNonceSource;

    use super::*;

    #[test]
    fn shards_data_and_metadata_separately_with_unique_nonces() {
        let c1 = PublishObject::new(Kind::Chunk, vec![b'a'; 64]);
        let c2 = PublishObject::new(Kind::Chunk, vec![b'b'; 64]);
        let c3 = PublishObject::new(Kind::Chunk, vec![b'c'; 64]);
        let m1 = PublishObject::new(Kind::Manifest, vec![0x01; 32]);
        let n1 = PublishObject::new(Kind::Node, vec![0x02; 32]);

        let nonces = CounterNonceSource::default();
        let present = BTreeSet::from([c2.id]);
        let Ok(packs) = shard_objects(
            &[c1.clone(), c2, c3.clone(), m1.clone(), n1.clone()],
            &present,
            80,
            &nonces,
        ) else {
            panic!("shard");
        };

        // c1 (64B) + c3 (64B) exceed seal_at=80B -> 2 data packs; m1 + n1 (64B) -> 1 metadata pack.
        assert_eq!(packs.len(), 3);
        assert_eq!(packs[0].flag, PackFlag::Data);
        assert_eq!(packs[1].flag, PackFlag::Data);
        assert_eq!(packs[2].flag, PackFlag::Metadata);

        let unique_nonces: BTreeSet<[u8; NONCE_BYTES]> = packs.iter().map(|p| p.nonce).collect();
        assert_eq!(unique_nonces.len(), 3);
    }

    #[test]
    fn accounts_for_header_and_frame_overhead_and_supports_optional_zstd() {
        use terrane_pack::{HardenedZstdCodec, PackScanner, PackVerifier};

        let nonces = CounterNonceSource::default();

        // 3 objects of 10 bytes each -> raw stored = 30 bytes, but each frame takes
        // 38 + 10 = 48 bytes plus 8-byte pack header:
        //   1 object  = 8 + 48 = 56 bytes
        //   2 objects = 8 + 96 = 104 bytes (>= limit 100!)
        // With seal_at = 10_000 and pack_size_limit = 100, header+frame overhead
        // MUST split them into 3 packs, each strictly < 100 bytes.
        let o1 = PublishObject::new(Kind::Chunk, vec![1u8; 10]);
        let o2 = PublishObject::new(Kind::Chunk, vec![2u8; 10]);
        let o3 = PublishObject::new(Kind::Chunk, vec![3u8; 10]);
        let refs = [&o1, &o2, &o3];
        let Ok(bounded) = shard_class_with_limit(&refs, PackFlag::Data, 10_000, 100, &nonces, None)
        else {
            panic!("bounded shard");
        };
        assert_eq!(bounded.len(), 3);
        for pack in &bounded {
            assert!((pack.pack_bytes.len() as u64) < 100);
        }

        // Optional zstd compression compresses repetitive chunks while keeping
        // tiny incompressible payloads raw, and passes PackVerifier!
        let codec = HardenedZstdCodec::default();
        let compressible = PublishObject::new(Kind::Chunk, vec![b'Z'; 4096]);
        let tiny = PublishObject::new(Kind::Chunk, vec![0x01, 0x02]);
        let Ok(zstd_packs) = shard_objects_with_codec(
            &[compressible.clone(), tiny.clone()],
            &BTreeSet::new(),
            DEFAULT_SEAL_AT,
            &nonces,
            Some(&codec),
        ) else {
            panic!("zstd shard");
        };
        assert_eq!(zstd_packs.len(), 1);
        assert!(
            PackVerifier::verify(zstd_packs[0].pack_id, &zstd_packs[0].pack_bytes, &codec).is_ok()
        );
        let Ok(bodies) = PackScanner::scan(&zstd_packs[0].pack_bytes) else {
            panic!("scan zstd pack");
        };
        let comp_body = bodies.iter().find(|b| b.id == compressible.id);
        let tiny_body = bodies.iter().find(|b| b.id == tiny.id);
        assert_eq!(comp_body.map(|b| b.codec), Some(PackCodec::Zstd));
        assert_eq!(tiny_body.map(|b| b.codec), Some(PackCodec::Raw));
    }
}
