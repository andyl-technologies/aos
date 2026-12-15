//! Micro-benchmark suites covering CPU-bound Terrane primitives:
//!
//! - `chunk_hash`: FastCDC chunking (`1 MiB` / `32 MiB`) and BLAKE3
//!   `object_id` / `file_id` hashing (`4 KiB` .. `32 MiB`).
//! - `pack_codec`: Hardened Zstd compress/decompress, `PackBuilder::close`,
//!   `PackScanner::scan`, `PackVerifier::verify_with_index`, and
//!   `PackIndex::lookup`.
//! - `cbor_format`: Canonical CBOR file `Manifest` (`100` / `10K` chunks),
//!   Prolly `StoredNode` (`1024` entries), `Hotcache`, and external shard
//!   encode/decode.
//! - `catalog_ops`: `prolly_leaf_shards`, `shard_tree_root`,
//!   `build_hotcache_with_shards`, `hotcache_lookup` (hit / miss),
//!   `hotcache_prefix_scan`, `overlay_attributed`, and `select_from_tiers`.

use std::collections::BTreeMap;
use std::hint::black_box;

use ed25519_dalek::SigningKey;
use terrane_authz::{
    Ed25519TokenScheme, Envelope, Grant, Pattern, RootBlock, Verb, issue_token_ed25519,
};
use terrane_catalog::hotcache::{
    Hotcache, VerifiedHotcache, build_hotcache_with_shards, hotcache_digest, hotcache_lookup,
    hotcache_prefix_scan,
};
use terrane_catalog::multimap::{
    EntryValue, Manifest as CatalogManifest, Record, RecordKey, decode_shard, encode_shard,
    normalize_records, overlay_attributed, prolly_leaf_shards, shard_tree_root,
};
use terrane_catalog::provenance::{ScopedLabel, Tier, TrustScope, Variant, select_from_tiers};
use terrane_catalog::recall::RecallSet;
use terrane_catalog::wal::{
    AttributedEntry, EntryKind, GENESIS_HASH, WalEntry, compute_unsigned_payload_hash,
    compute_variant_id,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::Manifest as FileManifest;
use terrane_core::ident::{file_id, object_id};
use terrane_format::domain::Domain;
use terrane_format::manifest::{decode_manifest, encode_manifest};
use terrane_format::node::{StoredEntry, StoredNode, decode_node, encode_node};
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackBuilder, PackCodec, PackScanner, PackVerifier, ZstdCodec,
    encode_index, index_for,
};

use crate::metrics::{AllocTracker, BenchMeasurement};
use crate::suites::{
    BenchConfig, BenchError, compressible_bytes, deterministic_bytes, measure_sync,
};

/// Executes all micro-benchmark suites matching `filter`.
///
/// # Errors
///
/// Returns [`BenchError`] if any fixture construction or codec call fails.
pub fn run_micro_suites(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    run_chunk_hash(quick, filter, tracker, out)?;
    run_pack_codec(quick, filter, tracker, out)?;
    run_cbor_format(quick, filter, tracker, out)?;
    run_catalog_ops(quick, filter, tracker, out)?;
    Ok(())
}

fn run_chunk_hash(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "chunk_hash";

    let profile = ChunkerProfile::production();

    if BenchConfig::matches_str(filter, SUITE, "fastcdc_1mib") {
        let buf = deterministic_bytes(0x1001, 1024 * 1024);
        let iters = if quick { 3 } else { 40 };
        out.push(measure_sync(
            SUITE,
            "fastcdc_1mib",
            if quick { 1 } else { 5 },
            iters,
            buf.len() as u64,
            tracker,
            || {
                let chunks = profile.chunk(black_box(&buf));
                black_box(chunks.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "fastcdc_32mib") {
        let len = if quick {
            2 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };
        let buf = deterministic_bytes(0x1002, len);
        let iters = if quick { 2 } else { 10 };
        out.push(measure_sync(
            SUITE,
            "fastcdc_32mib",
            1,
            iters,
            buf.len() as u64,
            tracker,
            || {
                let chunks = profile.chunk(black_box(&buf));
                black_box(chunks.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "blake3_object_id_4kib") {
        let buf = deterministic_bytes(0x1003, 4 * 1024);
        let iters = if quick { 20 } else { 2_000 };
        out.push(measure_sync(
            SUITE,
            "blake3_object_id_4kib",
            if quick { 2 } else { 100 },
            iters,
            buf.len() as u64,
            tracker,
            || {
                let d = object_id(Kind::Chunk, black_box(&buf));
                black_box(d);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "blake3_object_id_1mib") {
        let buf = deterministic_bytes(0x1004, 1024 * 1024);
        let iters = if quick { 3 } else { 60 };
        out.push(measure_sync(
            SUITE,
            "blake3_object_id_1mib",
            if quick { 1 } else { 5 },
            iters,
            buf.len() as u64,
            tracker,
            || {
                let d = object_id(Kind::Chunk, black_box(&buf));
                black_box(d);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "blake3_file_id_32mib") {
        let len = if quick {
            2 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };
        let buf = deterministic_bytes(0x1005, len);
        let iters = if quick { 2 } else { 10 };
        out.push(measure_sync(
            SUITE,
            "blake3_file_id_32mib",
            1,
            iters,
            buf.len() as u64,
            tracker,
            || {
                let d = file_id(black_box(&buf));
                black_box(d);
                Ok(())
            },
        )?);
    }

    Ok(())
}

fn run_pack_codec(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "pack_codec";
    let codec = HardenedZstdCodec::default();

    let payload_64k = compressible_bytes(0x2001, 64 * 1024);
    let compressed_64k = codec
        .compress(&payload_64k)
        .map_err(|err| BenchError::Fixture {
            bench: "zstd_compress_64kib",
            detail: err.to_string(),
        })?;

    if BenchConfig::matches_str(filter, SUITE, "zstd_compress_64kib") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "zstd_compress_64kib",
            if quick { 1 } else { 10 },
            iters,
            payload_64k.len() as u64,
            tracker,
            || {
                let c =
                    codec
                        .compress(black_box(&payload_64k))
                        .map_err(|err| BenchError::Fixture {
                            bench: "zstd_compress_64kib",
                            detail: err.to_string(),
                        })?;
                black_box(c.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "zstd_decompress_64kib") {
        let iters = if quick { 5 } else { 400 };
        out.push(measure_sync(
            SUITE,
            "zstd_decompress_64kib",
            if quick { 1 } else { 20 },
            iters,
            payload_64k.len() as u64,
            tracker,
            || {
                let d = codec
                    .decompress_bounded(black_box(&compressed_64k), 256 * 1024)
                    .map_err(|err| BenchError::Fixture {
                        bench: "zstd_decompress_64kib",
                        detail: err.to_string(),
                    })?;
                black_box(d.len());
                Ok(())
            },
        )?);
    }

    // Build a realistic 64-chunk (1 MiB logical) mixed Raw + Zstd pack.
    let body_count = if quick { 16usize } else { 64usize };
    let mut raw_bodies = Vec::with_capacity(body_count);
    let mut logical_bytes = 0u64;
    for i in 0..body_count {
        let chunk = compressible_bytes(0x2100 + i as u64, 16 * 1024);
        logical_bytes += chunk.len() as u64;
        let id = object_id(Kind::Chunk, &chunk);
        if i % 2 == 0 {
            let stored = codec.compress(&chunk).map_err(|err| BenchError::Fixture {
                bench: "pack_fixture",
                detail: err.to_string(),
            })?;
            raw_bodies.push(PackBody {
                kind: Kind::Chunk,
                id,
                codec: PackCodec::Zstd,
                stored,
            });
        } else {
            raw_bodies.push(PackBody {
                kind: Kind::Chunk,
                id,
                codec: PackCodec::Raw,
                stored: chunk,
            });
        }
    }

    let mut init_builder = PackBuilder::new();
    for b in &raw_bodies {
        init_builder
            .add(b.clone())
            .map_err(|err| BenchError::Fixture {
                bench: "pack_fixture",
                detail: err.to_string(),
            })?;
    }
    let pack_bytes = init_builder.close().map_err(|err| BenchError::Fixture {
        bench: "pack_fixture",
        detail: err.to_string(),
    })?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let scanned_bodies = PackScanner::scan(&pack_bytes).map_err(|err| BenchError::Fixture {
        bench: "pack_fixture",
        detail: err.to_string(),
    })?;
    let pack_index =
        index_for(&pack_bytes, &scanned_bodies).map_err(|err| BenchError::Fixture {
            bench: "pack_fixture",
            detail: err.to_string(),
        })?;
    let index_bytes = encode_index(&pack_index).map_err(|err| BenchError::Fixture {
        bench: "pack_fixture",
        detail: err.to_string(),
    })?;

    if BenchConfig::matches_str(filter, SUITE, "pack_builder_close") {
        let iters = if quick { 5 } else { 100 };
        out.push(measure_sync(
            SUITE,
            "pack_builder_close",
            if quick { 1 } else { 5 },
            iters,
            pack_bytes.len() as u64,
            tracker,
            || {
                let mut builder = PackBuilder::new();
                for b in &raw_bodies {
                    builder.add(b.clone()).map_err(|err| BenchError::Fixture {
                        bench: "pack_builder_close",
                        detail: err.to_string(),
                    })?;
                }
                let sealed = builder.close().map_err(|err| BenchError::Fixture {
                    bench: "pack_builder_close",
                    detail: err.to_string(),
                })?;
                black_box(sealed.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "pack_scanner_scan") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "pack_scanner_scan",
            if quick { 1 } else { 10 },
            iters,
            pack_bytes.len() as u64,
            tracker,
            || {
                let scanned = PackScanner::scan(black_box(&pack_bytes)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "pack_scanner_scan",
                        detail: err.to_string(),
                    }
                })?;
                black_box(scanned.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "pack_verifier_verify_with_index") {
        let iters = if quick { 3 } else { 60 };
        out.push(measure_sync(
            SUITE,
            "pack_verifier_verify_with_index",
            if quick { 1 } else { 5 },
            iters,
            logical_bytes,
            tracker,
            || {
                let (bodies, idx) = PackVerifier::verify_with_index(
                    pack_id,
                    black_box(&pack_bytes),
                    black_box(&index_bytes),
                    &codec,
                )
                .map_err(|err| BenchError::Fixture {
                    bench: "pack_verifier_verify_with_index",
                    detail: err.to_string(),
                })?;
                black_box((bodies.len(), idx.rows.len()));
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "pack_index_lookup_1024") {
        let row_count = if quick { 256usize } else { 1024usize };
        let mut idx_builder = PackBuilder::new();
        let mut lookup_ids = Vec::with_capacity(row_count);
        for i in 0..row_count {
            let b = PackBody::store_raw(Kind::Chunk, (i as u64).to_le_bytes().to_vec());
            lookup_ids.push(b.id);
            idx_builder.add(b).map_err(|err| BenchError::Fixture {
                bench: "pack_index_lookup_1024",
                detail: err.to_string(),
            })?;
        }
        let big_pack = idx_builder.close().map_err(|err| BenchError::Fixture {
            bench: "pack_index_lookup_1024",
            detail: err.to_string(),
        })?;
        let big_bodies = PackScanner::scan(&big_pack).map_err(|err| BenchError::Fixture {
            bench: "pack_index_lookup_1024",
            detail: err.to_string(),
        })?;
        let big_idx = index_for(&big_pack, &big_bodies).map_err(|err| BenchError::Fixture {
            bench: "pack_index_lookup_1024",
            detail: err.to_string(),
        })?;

        let iters = if quick { 50 } else { 5_000 };
        let mut cursor = 0usize;
        out.push(measure_sync(
            SUITE,
            "pack_index_lookup_1024",
            if quick { 5 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let target = &lookup_ids[cursor % lookup_ids.len()];
                cursor = cursor.wrapping_add(1);
                let found = big_idx.lookup(Kind::Chunk, black_box(target));
                black_box(found);
                Ok(())
            },
        )?);
    }

    Ok(())
}

fn make_file_manifest(chunk_count: usize) -> FileManifest {
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut size = 0u64;
    for i in 0..chunk_count {
        let len = 262_144u64 + ((i as u64) % 4096);
        let id = object_id(Kind::Chunk, &(i as u64).to_le_bytes());
        chunks.push((id, len));
        size += len;
    }
    FileManifest { size, chunks }
}

fn make_leaf_node(entry_count: usize) -> StoredNode {
    let mut items = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        let name = format!("file-{i:04}.bin").into_bytes();
        let digest = object_id(Kind::Chunk, &name);
        let entry = StoredEntry::File {
            executable: i % 5 == 0,
            size: 4096 + (i as u64) * 17,
            content: ContentRef::Inline(digest),
        };
        items.push((name, entry));
    }
    StoredNode::Leaf(items)
}

fn make_catalog_records(count: usize, ns: &[u8]) -> Vec<Record> {
    let writer_token = object_id(Kind::Token, b"bench-writer-token");
    let mut records = Vec::with_capacity(count);
    for i in 0..count {
        let key = format!("pkg/{:02}/item-{i:05}", i % 32).into_bytes();
        let content_id = object_id(Kind::Chunk, &key);
        let unsigned_payload_hash = object_id(Kind::Chunk, format!("u-{i}").as_bytes());
        let variant_id = object_id(Kind::Chunk, format!("v-{i}").as_bytes());
        records.push(Record {
            rkey: RecordKey {
                ns: ns.to_vec(),
                key,
                variant_id,
            },
            val: EntryValue {
                content_id,
                unsigned_payload_hash,
                writer_token_id: writer_token,
                metadata: vec![0xAB; 48],
                origin_claims: vec![(b"origin.ci".to_vec(), b"hydra".to_vec())],
                attested_at: 1_700_000_000 + i as u64,
                kind: EntryKind::Live,
            },
        });
    }
    normalize_records(&records)
}

fn run_cbor_format(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "cbor_format";

    let manifest_100 = make_file_manifest(100);
    let manifest_100_bytes = encode_manifest(&manifest_100).map_err(|err| BenchError::Fixture {
        bench: "manifest_cbor_100",
        detail: err.to_string(),
    })?;

    if BenchConfig::matches_str(filter, SUITE, "manifest_cbor_encode_100") {
        let iters = if quick { 10 } else { 500 };
        out.push(measure_sync(
            SUITE,
            "manifest_cbor_encode_100",
            if quick { 2 } else { 20 },
            iters,
            manifest_100_bytes.len() as u64,
            tracker,
            || {
                let bytes = encode_manifest(black_box(&manifest_100)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "manifest_cbor_encode_100",
                        detail: err.to_string(),
                    }
                })?;
                black_box(bytes.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "manifest_cbor_decode_100") {
        let iters = if quick { 10 } else { 500 };
        out.push(measure_sync(
            SUITE,
            "manifest_cbor_decode_100",
            if quick { 2 } else { 20 },
            iters,
            manifest_100_bytes.len() as u64,
            tracker,
            || {
                let m = decode_manifest(black_box(&manifest_100_bytes)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "manifest_cbor_decode_100",
                        detail: err.to_string(),
                    }
                })?;
                black_box(m.chunks.len());
                Ok(())
            },
        )?);
    }

    let count_10k = if quick { 1_000 } else { 10_000 };
    let manifest_10k = make_file_manifest(count_10k);
    let manifest_10k_bytes = encode_manifest(&manifest_10k).map_err(|err| BenchError::Fixture {
        bench: "manifest_cbor_10k",
        detail: err.to_string(),
    })?;

    if BenchConfig::matches_str(filter, SUITE, "manifest_cbor_encode_10k") {
        let iters = if quick { 3 } else { 30 };
        out.push(measure_sync(
            SUITE,
            "manifest_cbor_encode_10k",
            1,
            iters,
            manifest_10k_bytes.len() as u64,
            tracker,
            || {
                let bytes = encode_manifest(black_box(&manifest_10k)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "manifest_cbor_encode_10k",
                        detail: err.to_string(),
                    }
                })?;
                black_box(bytes.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "manifest_cbor_decode_10k") {
        let iters = if quick { 3 } else { 30 };
        out.push(measure_sync(
            SUITE,
            "manifest_cbor_decode_10k",
            1,
            iters,
            manifest_10k_bytes.len() as u64,
            tracker,
            || {
                let m = decode_manifest(black_box(&manifest_10k_bytes)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "manifest_cbor_decode_10k",
                        detail: err.to_string(),
                    }
                })?;
                black_box(m.chunks.len());
                Ok(())
            },
        )?);
    }

    let node_entries = if quick { 256 } else { 1024 };
    let leaf_node = make_leaf_node(node_entries);
    let leaf_node_bytes = encode_node(&leaf_node).map_err(|err| BenchError::Fixture {
        bench: "prolly_node_1024",
        detail: err.to_string(),
    })?;

    if BenchConfig::matches_str(filter, SUITE, "prolly_node_encode_1024") {
        let iters = if quick { 5 } else { 150 };
        out.push(measure_sync(
            SUITE,
            "prolly_node_encode_1024",
            if quick { 1 } else { 10 },
            iters,
            leaf_node_bytes.len() as u64,
            tracker,
            || {
                let bytes =
                    encode_node(black_box(&leaf_node)).map_err(|err| BenchError::Fixture {
                        bench: "prolly_node_encode_1024",
                        detail: err.to_string(),
                    })?;
                black_box(bytes.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "prolly_node_decode_1024") {
        let iters = if quick { 5 } else { 150 };
        out.push(measure_sync(
            SUITE,
            "prolly_node_decode_1024",
            if quick { 1 } else { 10 },
            iters,
            leaf_node_bytes.len() as u64,
            tracker,
            || {
                let n = decode_node(black_box(&leaf_node_bytes)).map_err(|err| {
                    BenchError::Fixture {
                        bench: "prolly_node_decode_1024",
                        detail: err.to_string(),
                    }
                })?;
                black_box(n.item_count());
                Ok(())
            },
        )?);
    }

    let records = make_catalog_records(if quick { 200 } else { 1_000 }, b"nix");
    let (hc, shards) =
        build_hotcache_with_shards(&records, 65_536).map_err(|err| BenchError::Fixture {
            bench: "hotcache_cbor",
            detail: err.to_string(),
        })?;
    let hc_bytes = hc.encode().map_err(|err| BenchError::Fixture {
        bench: "hotcache_cbor",
        detail: err.to_string(),
    })?;
    let first_shard = shards.first().map(|(_, rs)| rs.clone()).unwrap_or_default();
    let shard_bytes = encode_shard(&first_shard).map_err(|err| BenchError::Fixture {
        bench: "shard_cbor",
        detail: err.to_string(),
    })?;

    if BenchConfig::matches_str(filter, SUITE, "hotcache_encode_decode") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "hotcache_encode_decode",
            if quick { 1 } else { 10 },
            iters,
            hc_bytes.len() as u64,
            tracker,
            || {
                let enc = hc.encode().map_err(|err| BenchError::Fixture {
                    bench: "hotcache_encode_decode",
                    detail: err.to_string(),
                })?;
                let dec = Hotcache::decode(black_box(&enc)).map_err(|err| BenchError::Fixture {
                    bench: "hotcache_encode_decode",
                    detail: err.to_string(),
                })?;
                black_box(dec.shards.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "shard_encode_decode") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "shard_encode_decode",
            if quick { 1 } else { 10 },
            iters,
            shard_bytes.len() as u64,
            tracker,
            || {
                let enc =
                    encode_shard(black_box(&first_shard)).map_err(|err| BenchError::Fixture {
                        bench: "shard_encode_decode",
                        detail: err.to_string(),
                    })?;
                let dec = decode_shard(black_box(&enc)).map_err(|err| BenchError::Fixture {
                    bench: "shard_encode_decode",
                    detail: err.to_string(),
                })?;
                black_box(dec.len());
                Ok(())
            },
        )?);
    }

    Ok(())
}

fn run_catalog_ops(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "catalog_ops";

    let rec_count = if quick { 200 } else { 2_000 };
    let records = make_catalog_records(rec_count, b"nix");
    let (hc, shards) =
        build_hotcache_with_shards(&records, 65_536).map_err(|err| BenchError::Fixture {
            bench: "catalog_ops_fixture",
            detail: err.to_string(),
        })?;
    let hc_hash = hotcache_digest(&hc).map_err(|err| BenchError::Fixture {
        bench: "catalog_ops_fixture",
        detail: err.to_string(),
    })?;
    let manifest = CatalogManifest {
        catalog_id: vec![0x42; 16],
        domain: Domain::Public,
        seq: 1,
        prev_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
        tree_root: hc.root,
        pack_dir_root: GENESIS_HASH,
        watermarks: Vec::new(),
        recall_root: GENESIS_HASH,
        hotcache_hash: hc_hash,
        compactor_epoch: 1,
        created_at: 1_700_000_000,
    };
    let shard_map: BTreeMap<Digest, Vec<Record>> = shards.into_iter().collect();

    if BenchConfig::matches_str(filter, SUITE, "prolly_leaf_shards") {
        let iters = if quick { 3 } else { 25 };
        out.push(measure_sync(
            SUITE,
            "prolly_leaf_shards",
            1,
            iters,
            0,
            tracker,
            || {
                let s =
                    prolly_leaf_shards(black_box(&records)).map_err(|err| BenchError::Fixture {
                        bench: "prolly_leaf_shards",
                        detail: err.to_string(),
                    })?;
                black_box(s.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "shard_tree_root") {
        let iters = if quick { 10 } else { 500 };
        out.push(measure_sync(
            SUITE,
            "shard_tree_root",
            if quick { 2 } else { 20 },
            iters,
            0,
            tracker,
            || {
                let root =
                    shard_tree_root(black_box(&hc.shards)).map_err(|err| BenchError::Fixture {
                        bench: "shard_tree_root",
                        detail: err.to_string(),
                    })?;
                black_box(root);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "build_hotcache_with_shards") {
        let iters = if quick { 3 } else { 20 };
        out.push(measure_sync(
            SUITE,
            "build_hotcache_with_shards",
            1,
            iters,
            0,
            tracker,
            || {
                let (h, s) =
                    build_hotcache_with_shards(black_box(&records), 65_536).map_err(|err| {
                        BenchError::Fixture {
                            bench: "build_hotcache_with_shards",
                            detail: err.to_string(),
                        }
                    })?;
                black_box((h.shards.len(), s.len()));
                Ok(())
            },
        )?);
    }

    let hit_key = records[records.len() / 2].rkey.key.clone();
    if BenchConfig::matches_str(filter, SUITE, "hotcache_lookup_hit") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "hotcache_lookup_hit",
            if quick { 1 } else { 10 },
            iters,
            0,
            tracker,
            || {
                let res = hotcache_lookup(
                    &manifest,
                    &hc,
                    |nid| shard_map.get(&nid).cloned(),
                    b"nix",
                    black_box(&hit_key),
                );
                black_box(res.map(|v| v.len()));
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "hotcache_lookup_miss") {
        let iters = if quick { 5 } else { 200 };
        out.push(measure_sync(
            SUITE,
            "hotcache_lookup_miss",
            if quick { 1 } else { 10 },
            iters,
            0,
            tracker,
            || {
                let res = hotcache_lookup(
                    &manifest,
                    &hc,
                    |nid| shard_map.get(&nid).cloned(),
                    b"nix",
                    black_box(b"pkg/99/nonexistent-key"),
                );
                black_box(res.map(|v| v.len()));
                Ok(())
            },
        )?);
    }

    let verified_shards: Vec<(Digest, Vec<Record>)> =
        shard_map.iter().map(|(k, v)| (*k, v.clone())).collect();
    let verified_hc =
        VerifiedHotcache::verify(&manifest, hc.clone(), verified_shards).ok_or_else(|| {
            BenchError::Fixture {
                bench: "verified_hotcache_lookup",
                detail: "VerifiedHotcache::verify failed".to_owned(),
            }
        })?;

    if BenchConfig::matches_str(filter, SUITE, "verified_hotcache_lookup_hit") {
        let iters = if quick { 20 } else { 5_000 };
        out.push(measure_sync(
            SUITE,
            "verified_hotcache_lookup_hit",
            if quick { 2 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let res = verified_hc.lookup(&manifest, b"nix", black_box(&hit_key));
                black_box(res.map(|v| v.len()));
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "verified_hotcache_lookup_miss") {
        let iters = if quick { 20 } else { 5_000 };
        out.push(measure_sync(
            SUITE,
            "verified_hotcache_lookup_miss",
            if quick { 2 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let res =
                    verified_hc.lookup(&manifest, b"nix", black_box(b"pkg/99/nonexistent-key"));
                black_box(res.map(|v| v.len()));
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "hotcache_prefix_scan") {
        let iters = if quick { 5 } else { 100 };
        out.push(measure_sync(
            SUITE,
            "hotcache_prefix_scan",
            if quick { 1 } else { 5 },
            iters,
            0,
            tracker,
            || {
                let res = hotcache_prefix_scan(
                    &manifest,
                    &hc,
                    |nid| shard_map.get(&nid).cloned(),
                    b"nix",
                    black_box(b"pkg/05/"),
                );
                black_box(res.map(|v| v.len()));
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "overlay_attributed") {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let pat = Pattern::parse_utf8("**").ok_or_else(|| BenchError::Fixture {
            bench: "overlay_attributed",
            detail: "pattern parse failed".to_owned(),
        })?;
        let root = RootBlock {
            subject: b"bench-writer".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: pat,
                verbs: vec![Verb::Commit],
            }],
            claims: vec![(b"origin.ci".to_vec(), b"hydra".to_vec())],
            holder: holder.verifying_key().to_bytes().to_vec(),
            expiry: 2_000_000_000,
        };
        let token = issue_token_ed25519(&issuer, root).map_err(|err| BenchError::Fixture {
            bench: "overlay_attributed",
            detail: err.to_string(),
        })?;
        let delta_len = if quick { 10 } else { 64 };
        let mut l0 = Vec::with_capacity(delta_len);
        for i in 0..delta_len {
            let key = format!("pkg/01/new-{i:04}").into_bytes();
            let entry = WalEntry {
                ns: b"nix".to_vec(),
                key: key.clone(),
                content_id: object_id(Kind::Chunk, &key),
                metadata: vec![0xCD; 32],
                attested_at: 1_700_010_000 + i as u64,
                kind: EntryKind::Live,
            };
            l0.push(AttributedEntry {
                domain: Domain::Public,
                writer_id: b"bench-writer".to_vec(),
                seq: 1,
                segment_hash: GENESIS_HASH,
                server_created_at: 1_700_010_000 + i as u64,
                token: token.clone(),
                signer: holder.verifying_key().to_bytes().to_vec(),
                entry,
                effective_attested_at: 1_700_010_000 + i as u64,
            });
        }
        let dummy_env = Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: vec![0u8; 32],
            timestamp: 0,
            nonce: Vec::new(),
            selector_hash: vec![0u8; 32],
        };
        let auth_scheme = Ed25519TokenScheme::new(&dummy_env);

        let iters = if quick { 3 } else { 40 };
        out.push(measure_sync(
            SUITE,
            "overlay_attributed",
            1,
            iters,
            0,
            tracker,
            || {
                let merged = overlay_attributed(&auth_scheme, black_box(&records), black_box(&l0))
                    .map_err(|err| BenchError::Fixture {
                        bench: "overlay_attributed",
                        detail: err.to_string(),
                    })?;
                black_box(merged.len());
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "select_from_tiers") {
        let mut variants = Vec::with_capacity(16);
        let token_id = object_id(Kind::Token, b"tier-writer");
        for i in 0..16u64 {
            let entry = WalEntry {
                ns: b"nix".to_vec(),
                key: b"pkg/01/hot".to_vec(),
                content_id: object_id(Kind::Chunk, &i.to_le_bytes()),
                metadata: vec![0x55; 24],
                attested_at: 1_700_000_000 + i,
                kind: EntryKind::Live,
            };
            let vid = compute_variant_id(&Domain::Public, token_id, &entry).map_err(|err| {
                BenchError::Fixture {
                    bench: "select_from_tiers",
                    detail: err.to_string(),
                }
            })?;
            let uph = compute_unsigned_payload_hash(&Domain::Public, &entry).map_err(|err| {
                BenchError::Fixture {
                    bench: "select_from_tiers",
                    detail: err.to_string(),
                }
            })?;
            let labels = if i % 4 == 0 {
                vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: b"origin.ci".to_vec(),
                    value: b"prod".to_vec(),
                }]
            } else {
                vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: b"origin.ci".to_vec(),
                    value: b"staging".to_vec(),
                }]
            };
            variants.push(Variant {
                ns: entry.ns,
                key: entry.key,
                variant_id: vid,
                content_id: entry.content_id,
                unsigned_payload_hash: uph,
                writer_token_id: token_id,
                metadata: entry.metadata,
                labels,
                attested_at: entry.attested_at,
                kind: entry.kind,
                raw_signature: Vec::new(),
            });
        }
        let tiers = vec![
            Tier {
                name: b"prod".to_vec(),
                required_labels: vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: b"origin.ci".to_vec(),
                    value: b"prod".to_vec(),
                }],
                priority: 10,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: false,
            },
            Tier {
                name: b"staging".to_vec(),
                required_labels: vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: b"origin.ci".to_vec(),
                    value: b"staging".to_vec(),
                }],
                priority: 5,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            },
        ];
        let recalls = RecallSet::empty();

        let iters = if quick { 50 } else { 5_000 };
        out.push(measure_sync(
            SUITE,
            "select_from_tiers",
            if quick { 5 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let picked = select_from_tiers(&[], &recalls, black_box(&variants), &tiers);
                black_box(picked);
                Ok(())
            },
        )?);
    }

    Ok(())
}
