//! Macro-benchmark suites measuring end-to-end Terrane workflows, concurrency
//! scaling, and I/O amplification:
//!
//! - `compact_gc`: [`Compactor::run_once`] incremental WAL compaction over
//!   1K / 5K L1 records, and [`Collector::run_cycle`] over multi-manifest stores
//!   with chunked/inline files and dead packs.
//! - `gateway_http`: In-process `terraned` Axum router under 1 / 8 / 32
//!   concurrent clients for `CatalogGet`, `PackGet Range`, `CatalogGet` with
//!   `ns = "access"` touch emission, and `WalAppend`.
//! - `edge_rtt`: [`EdgeRuntime`] over [`CountingEdgeBucket`] with `M = 10`
//!   historical manifests, `E = 20` endorsements, and `R = 5` recalls on
//!   `CatalogGet` (hit / miss) and `PackGet`.
//! - `host_stack`: [`IndexView::locate`] and [`FuseState`] `LOOKUP` / `GETATTR`
//!   / `READDIRPLUS` over a 5,000-file structural index.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, StatusCode, header};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt as _;
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Envelope, Grant, PROOF_HEADER, Pattern, Proof, RootBlock,
    Token, TokenBundle, Verb, WRITER_ID_CLAIM_KEY, encode_authorization_header,
    issue_token_ed25519, sign_proof_ed25519,
};
use terrane_cached::{
    CacheDaemonError, HostCacheConfig, HostCacheDaemon, ManualHostClock, SealerClient,
    UpstreamFetcher, prepare_cache_directory_layout,
};
use terrane_catalog::hotcache::{build_hotcache_with_shards, hotcache_digest};
use terrane_catalog::multimap::{
    EntryValue, Manifest as CatalogManifest, Record, RecordKey, encode_shard, manifest_hash,
    normalize_records,
};
use terrane_catalog::pack_dir::{
    PackDirEntry, PackLocation, encode_pack_dir_index, encode_pack_dir_shard, normalize_pack_dir,
    pack_dir_tree_root, prolly_pack_dir_shards,
};
use terrane_catalog::provenance::{DigestTarget, Endorsement};
use terrane_catalog::recall::{
    RecallEntry, RecallSet, RecallTarget, Snapshot, Timestamp, canonicalize_recalls,
};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, Watermark, merkle_root,
    segment_hash, segment_preimage,
};
use terrane_checkout::{execute_checkout_streaming, ingest_root, scan_directory};
use terrane_compact::{Compactor, CompactorConfig, CompactorKeys};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::content::{CborManifestCodec, Manifest as FileManifest, ManifestCodec as _};
use terrane_core::ident::{file_id, format_digest, object_id};
use terrane_core::tree::Node;
use terrane_edge::sigv4::SigV4Config;
use terrane_edge::{EdgeHttpRequest, EdgeRuntime, EdgeRuntimeConfig};
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::manifest::{encode_manifest, store_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node, encode_node};
use terrane_format::records::StoreRecord;
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::wal_keys::WalKey;
use terrane_fuse::state::{
    FuseConfig, FuseEnv, FuseState, Reply as FuseReply, Request as FuseRequest, step as fuse_step,
};
use terrane_gc::{CatalogTiming, Collector, GcConfig};
use terrane_index::{IndexBuilder, IndexView};
use terrane_mount::mount::ROOT_INO;
use terrane_mount::surface::ReaderMode;
use terrane_pack::{PackBody, PackBuilder, PackScanner, encode_index, index_for, index_of};
use terrane_seal::{Sealer, serve_listener_until};
use terrane_store::writer::StreamingPackWriter;
use terrane_store::{
    CatalogClient, CatalogClientConfig, CounterNonceSource, DEFAULT_OBJECT_CACHE_BYTES,
    DemandPackReader, FsStore, ManualClock, MemoryBucket, ObjectStore, OpenMode,
    ResolvedDomainCatalog, TypedStore,
};
use terrane_wire::route::{Method as WireMethod, Route, cut_target};
use terraned::{DynStore, TerranedConfig, TerranedService, build_router};
use tokio::task::JoinSet;
use tower::ServiceExt as _;

use crate::counting::{CountingEdgeBucket, CountingStore};
use crate::metrics::{AllocTracker, BenchMeasurement};
use crate::suites::{BenchConfig, BenchError, deterministic_bytes, measure_async, measure_sync};

/// Executes all macro-benchmark suites matching `filter`.
///
/// # Errors
///
/// Returns [`BenchError`] if any fixture or runtime step fails.
pub async fn run_macro_suites(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    run_compact_gc(quick, filter, tracker, out).await?;
    run_gateway_http(quick, filter, tracker, out).await?;
    run_edge_rtt(quick, filter, tracker, out).await?;
    run_host_stack(quick, filter, tracker, out)?;
    run_cli_demand(quick, filter, tracker, out).await?;
    run_host_cache_seal_pipeline(quick, filter, tracker, out).await?;
    run_cli_ingest_checkout_stream(quick, filter, tracker, out).await?;
    run_fs_store_create_burst(quick, filter, tracker, out).await?;
    Ok(())
}

fn fixture_err(bench: &'static str, err: impl std::fmt::Display) -> BenchError {
    BenchError::Fixture {
        bench,
        detail: err.to_string(),
    }
}

fn make_token(
    issuer: &SigningKey,
    holder: &SigningKey,
    subject: &[u8],
    writer_id: Option<&[u8]>,
    verbs: Vec<Verb>,
) -> Result<Token, BenchError> {
    let pat = Pattern::parse_utf8("**")
        .ok_or_else(|| fixture_err("make_token", "invalid catch-all pattern"))?;
    let mut claims = vec![(b"origin.ci".to_vec(), b"bench".to_vec())];
    if let Some(wid) = writer_id {
        claims.push((WRITER_ID_CLAIM_KEY.to_vec(), wid.to_vec()));
    }
    let root = RootBlock {
        subject: subject.to_vec(),
        grants: vec![Grant {
            domain: Domain::Public,
            pattern: pat,
            verbs,
        }],
        claims,
        holder: holder.verifying_key().to_bytes().to_vec(),
        expiry: 2_000_000_000,
    };
    issue_token_ed25519(issuer, root).map_err(|e| fixture_err("make_token", e))
}

#[allow(clippy::too_many_arguments)]
fn make_signed_wal_segment(
    catalog_id: &[u8],
    domain: &Domain,
    writer: &[u8],
    seq: u64,
    prev_wal_hash: Digest,
    base_l1_epoch: u64,
    token: &Token,
    holder: &SigningKey,
    entries: Vec<WalEntry>,
) -> Result<(WalSegment, Digest), BenchError> {
    let mroot = merkle_root(&entries).map_err(|e| fixture_err("wal_segment", e))?;
    let mut seg = WalSegment {
        header: SegmentHeader {
            catalog_id: catalog_id.to_vec(),
            domain: domain.clone(),
            writer_id: writer.to_vec(),
            seq,
            prev_wal_hash,
            base_l1_epoch,
            delta_packs: Vec::new(),
            token: token.clone(),
            segment_merkle_root: mroot,
            filter_summary: Vec::new(),
            signer: holder.verifying_key().to_bytes().to_vec(),
            caller_token: None,
            signature: Vec::new(),
        },
        entries,
    };
    let preimage = segment_preimage(&seg.header).map_err(|e| fixture_err("wal_segment", e))?;
    seg.header.signature = holder.sign(&preimage).to_bytes().to_vec();
    let hash = segment_hash(&seg).map_err(|e| fixture_err("wal_segment", e))?;
    Ok((seg, hash))
}

fn sign_timestamp(ts_sk: &SigningKey, ts: &mut Timestamp) -> Result<(), BenchError> {
    ts.signer = ts_sk.verifying_key().to_bytes().to_vec();
    let pre = ts.preimage().map_err(|e| fixture_err("sign_ts", e))?;
    ts.signature = ts_sk.sign(&pre).to_bytes().to_vec();
    Ok(())
}

fn make_l1_records(count: usize, writer_token_id: Digest) -> Vec<Record> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let key = format!("pkg/{:02}/obj-{i:05}", i % 32).into_bytes();
        let content_id = object_id(Kind::Chunk, &key);
        let uph = object_id(Kind::Chunk, format!("uph-{i}").as_bytes());
        let vid = object_id(Kind::Chunk, format!("vid-{i}").as_bytes());
        out.push(Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key,
                variant_id: vid,
            },
            val: EntryValue {
                content_id,
                unsigned_payload_hash: uph,
                writer_token_id,
                metadata: vec![0x42; 32],
                origin_claims: vec![(b"origin.ci".to_vec(), b"bench".to_vec())],
                attested_at: 1_700_000_000 + i as u64,
                kind: EntryKind::Live,
            },
        });
    }
    normalize_records(&out)
}

async fn seed_store_put(
    bucket: &MemoryBucket,
    key: &str,
    bytes: Vec<u8>,
) -> Result<(), BenchError> {
    let _ = bucket
        .create(key, Bytes::from(bytes))
        .await
        .map_err(|e| fixture_err("seed_store_put", e))?;
    Ok(())
}

/// Builds a fresh store with `l1_count` L1 records already published at
/// manifest seq 1, `old_wal_count` already-compacted WAL segments still present
/// under `public/wal/`, and 1 uncompacted WAL segment with `delta_entries`
/// entries ready for incremental compaction.
async fn build_compact_fixture(
    l1_count: usize,
    old_wal_count: u64,
    delta_entries: usize,
) -> Result<(MemoryBucket, CompactorConfig, u64), BenchError> {
    let now = 1_700_000_500u64;
    let bucket = MemoryBucket::with_clock(now, 0);
    let store_rec = StoreRecord::new([0xA1; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    seed_store_put(
        &bucket,
        "STORE",
        store_rec
            .encode()
            .map_err(|e| fixture_err("compact_fixture", e))?,
    )
    .await?;

    let issuer = SigningKey::from_bytes(&[0x11; 32]);
    let holder = SigningKey::from_bytes(&[0x22; 32]);
    let snap_seed = [0x33; 32];
    let ts_seed = [0x44; 32];
    let writer_name = b"bench-w1";
    let token = make_token(
        &issuer,
        &holder,
        writer_name,
        Some(writer_name),
        vec![Verb::Read, Verb::Commit],
    )?;
    let token_id = token.id().map_err(|e| fixture_err("compact_fixture", e))?;

    // Write `old_wal_count` already-compacted WAL segments (seq 1..=old_wal_count).
    let mut prev_hash = GENESIS_HASH;
    for seq in 1..=old_wal_count {
        let entry = WalEntry {
            ns: b"nix".to_vec(),
            key: format!("old/seg-{seq:03}").into_bytes(),
            content_id: object_id(Kind::Chunk, &seq.to_le_bytes()),
            metadata: vec![0x10; 16],
            attested_at: now - 10,
            kind: EntryKind::Live,
        };
        let (seg, sh) = make_signed_wal_segment(
            &catalog_id,
            &Domain::Public,
            writer_name,
            seq,
            prev_hash,
            0,
            &token,
            &holder,
            vec![entry],
        )?;
        let wkey = (WalKey::Segment {
            domain: Domain::Public,
            writer: writer_name.to_vec(),
            seq,
        })
        .render()
        .map_err(|e| fixture_err("compact_fixture", e))?;
        seed_store_put(
            &bucket,
            &wkey,
            seg.encode()
                .map_err(|e| fixture_err("compact_fixture", e))?,
        )
        .await?;
        prev_hash = sh;
    }

    // Publish base L1 manifest (seq = 1) with `l1_count` records and watermark at `old_wal_count`.
    let records = make_l1_records(l1_count, token_id);
    let (hc, shards) = build_hotcache_with_shards(&records, 65_536)
        .map_err(|e| fixture_err("compact_fixture", e))?;
    let hc_bytes = hc.encode().map_err(|e| fixture_err("compact_fixture", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("compact_fixture", e))?;
    for (nid, recs) in &shards {
        let skey = (CatalogKey::HotcacheShard {
            domain: Domain::Public,
            node_id: *nid,
        })
        .render()
        .map_err(|e| fixture_err("compact_fixture", e))?;
        seed_store_put(
            &bucket,
            &skey,
            encode_shard(recs).map_err(|e| fixture_err("compact_fixture", e))?,
        )
        .await?;
    }
    let hkey = (CatalogKey::Hotcache {
        domain: Domain::Public,
        digest: hc_digest,
    })
    .render()
    .map_err(|e| fixture_err("compact_fixture", e))?;
    seed_store_put(&bucket, &hkey, hc_bytes).await?;

    let pd_root = pack_dir_tree_root(&[]).map_err(|e| fixture_err("compact_fixture", e))?;
    let pd_idx_bytes = encode_pack_dir_index(&[]).map_err(|e| fixture_err("compact_fixture", e))?;
    let pd_key = (CatalogKey::PackDir {
        domain: Domain::Public,
        node_id: pd_root,
    })
    .render()
    .map_err(|e| fixture_err("compact_fixture", e))?;
    seed_store_put(&bucket, &pd_key, pd_idx_bytes).await?;

    let manifest = CatalogManifest {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        seq: 1,
        prev_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
        tree_root: hc.root,
        pack_dir_root: pd_root,
        watermarks: vec![(
            writer_name.to_vec(),
            Watermark {
                seq: old_wal_count,
                wal_hash: prev_hash,
            },
        )],
        recall_root: RecallSet::empty().root(),
        hotcache_hash: hc_digest,
        compactor_epoch: 1,
        created_at: now - 5,
    };
    let mkey = (CatalogKey::Manifest {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("compact_fixture", e))?;
    let mbytes = manifest
        .encode()
        .map_err(|e| fixture_err("compact_fixture", e))?;
    seed_store_put(&bucket, &mkey, mbytes).await?;

    let mut snap = Snapshot::of_manifest(&manifest, RecallSet::empty(), Vec::new(), Vec::new())
        .map_err(|e| fixture_err("compact_fixture", e))?;
    snap.sign(&Ed25519StrictScheme, &snap_seed)
        .map_err(|e| fixture_err("compact_fixture", e))?;
    let skey = (CatalogKey::Snapshot {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("compact_fixture", e))?;
    seed_store_put(
        &bucket,
        &skey,
        snap.encode()
            .map_err(|e| fixture_err("compact_fixture", e))?,
    )
    .await?;

    // Append 1 new uncompacted WAL segment with `delta_entries` entries.
    let mut new_entries = Vec::with_capacity(delta_entries);
    for i in 0..delta_entries {
        let key = format!("pkg/00/delta-{i:04}").into_bytes();
        new_entries.push(WalEntry {
            ns: b"nix".to_vec(),
            key: key.clone(),
            content_id: object_id(Kind::Chunk, &key),
            metadata: vec![0x99; 32],
            attested_at: now,
            kind: EntryKind::Live,
        });
    }
    let next_seq = old_wal_count + 1;
    let (new_seg, _) = make_signed_wal_segment(
        &catalog_id,
        &Domain::Public,
        writer_name,
        next_seq,
        prev_hash,
        1,
        &token,
        &holder,
        new_entries,
    )?;
    let nwkey = (WalKey::Segment {
        domain: Domain::Public,
        writer: writer_name.to_vec(),
        seq: next_seq,
    })
    .render()
    .map_err(|e| fixture_err("compact_fixture", e))?;
    seed_store_put(
        &bucket,
        &nwkey,
        new_seg
            .encode()
            .map_err(|e| fixture_err("compact_fixture", e))?,
    )
    .await?;

    let keys =
        CompactorKeys::new(snap_seed, ts_seed).map_err(|e| fixture_err("compact_fixture", e))?;
    let mut cfg = CompactorConfig::with_defaults("bench-compactor", Domain::Public, keys);
    cfg.issuer_keys = vec![issuer.verifying_key().to_bytes().to_vec()];

    Ok((bucket, cfg, now))
}

/// Builds a GC fixture with multiple historical manifests sharing shards,
/// live chunked files (`Commit -> Node -> FileManifest -> Chunk`) + inline files,
/// live data & metadata packs, and aged dead/spare data packs.
async fn build_gc_fixture(quick: bool) -> Result<(MemoryBucket, GcConfig, u64), BenchError> {
    let created_at = 1_700_000_000u64;
    let timing = CatalogTiming::standard();
    let gc_now = created_at + timing.grace + 1_000;
    let bucket = MemoryBucket::with_clock(created_at, 0);

    let store_rec = StoreRecord::new([0xB2; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    seed_store_put(
        &bucket,
        "STORE",
        store_rec
            .encode()
            .map_err(|e| fixture_err("gc_fixture", e))?,
    )
    .await?;

    let commit_sk = SigningKey::from_bytes(&[0x55; 32]);
    let snap_seed = [0x66; 32];
    let writer_token_id = object_id(Kind::Token, b"gc-writer");

    let chunk_size = if quick { 4 * 1024 } else { 32 * 1024 };
    let chunks_per_file = if quick { 8usize } else { 32usize };
    let live_files = if quick { 2usize } else { 4usize };
    let dead_packs = if quick { 2usize } else { 4usize };

    let mut data_builder = PackBuilder::new();
    let mut meta_builder = PackBuilder::new();
    let mut root_commits = Vec::with_capacity(live_files);

    for f in 0..live_files {
        let mut manifest_chunks = Vec::with_capacity(chunks_per_file);
        let mut total_size = 0u64;
        for c in 0..chunks_per_file {
            let payload = deterministic_bytes(0x7000 + (f as u64) * 100 + c as u64, chunk_size);
            let body = PackBody::store_raw(Kind::Chunk, payload);
            manifest_chunks.push((body.id, chunk_size as u64));
            total_size += chunk_size as u64;
            data_builder
                .add(body)
                .map_err(|e| fixture_err("gc_fixture", e))?;
        }
        let fmanifest = FileManifest {
            size: total_size,
            chunks: manifest_chunks,
        };
        let fm_bytes = encode_manifest(&fmanifest).map_err(|e| fixture_err("gc_fixture", e))?;
        let fm_body = PackBody::store_raw(Kind::Manifest, fm_bytes);
        let fm_id = fm_body.id;
        meta_builder
            .add(fm_body)
            .map_err(|e| fixture_err("gc_fixture", e))?;

        let inline_bytes = deterministic_bytes(0x7500 + f as u64, 512);
        let inline_body = PackBody::store_raw(Kind::Chunk, inline_bytes);
        let inline_id = inline_body.id;
        data_builder
            .add(inline_body)
            .map_err(|e| fixture_err("gc_fixture", e))?;

        let leaf = StoredNode::Leaf(vec![
            (
                b"chunked.bin".to_vec(),
                StoredEntry::File {
                    executable: false,
                    size: total_size,
                    content: ContentRef::Chunked(fm_id),
                },
            ),
            (
                b"inline.txt".to_vec(),
                StoredEntry::File {
                    executable: false,
                    size: 512,
                    content: ContentRef::Inline(inline_id),
                },
            ),
        ]);
        let node_bytes = encode_node(&leaf).map_err(|e| fixture_err("gc_fixture", e))?;
        let node_body = PackBody::store_raw(Kind::Node, node_bytes);
        let node_id = node_body.id;
        meta_builder
            .add(node_body)
            .map_err(|e| fixture_err("gc_fixture", e))?;

        let commit = StoredCommit {
            tree: node_id,
            parents: Vec::new(),
            author: "bench".to_owned(),
            time: created_at,
            message: format!("live commit {f}"),
            token: writer_token_id,
            signer: Vec::new(),
            signature: Vec::new(),
        };
        let commit = sign_commit(&Ed25519StrictScheme, &commit_sk.to_bytes(), &commit)
            .map_err(|e| fixture_err("gc_fixture", e))?;
        let commit_bytes = encode_commit(&commit).map_err(|e| fixture_err("gc_fixture", e))?;
        let commit_body = PackBody::store_raw(Kind::Commit, commit_bytes);
        root_commits.push(commit_body.id);
        meta_builder
            .add(commit_body)
            .map_err(|e| fixture_err("gc_fixture", e))?;
    }

    // Store live data pack and live metadata pack.
    let mut pd_entries: Vec<(Digest, PackDirEntry)> = Vec::new();
    for (nonce_byte, builder) in [(0x01u8, data_builder), (0x02u8, meta_builder)] {
        let pack_bytes = builder.close().map_err(|e| fixture_err("gc_fixture", e))?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let bodies = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("gc_fixture", e))?;
        let idx = index_for(&pack_bytes, &bodies).map_err(|e| fixture_err("gc_fixture", e))?;
        let idx_bytes = encode_index(&idx).map_err(|e| fixture_err("gc_fixture", e))?;
        let nonce = [nonce_byte; NONCE_BYTES];
        let pkey = (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        let ikey = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(&bucket, &pkey, pack_bytes).await?;
        seed_store_put(&bucket, &ikey, idx_bytes).await?;

        let loc = PackLocation::Main {
            domain: Domain::Public,
            pack_id,
            nonce: nonce.to_vec(),
        };
        for row in &idx.rows {
            pd_entries.push((
                row.id,
                PackDirEntry {
                    location: loc.clone(),
                    offset: row.offset,
                    len: row.length,
                },
            ));
        }
    }

    // Store aged dead/spare data packs that GC should tombstone.
    for d in 0..dead_packs {
        let mut dead_builder = PackBuilder::new();
        for c in 0..4usize {
            let payload = deterministic_bytes(0x9000 + (d as u64) * 16 + c as u64, chunk_size);
            dead_builder
                .add(PackBody::store_raw(Kind::Chunk, payload))
                .map_err(|e| fixture_err("gc_fixture", e))?;
        }
        let pack_bytes = dead_builder
            .close()
            .map_err(|e| fixture_err("gc_fixture", e))?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let bodies = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("gc_fixture", e))?;
        let idx = index_for(&pack_bytes, &bodies).map_err(|e| fixture_err("gc_fixture", e))?;
        let idx_bytes = encode_index(&idx).map_err(|e| fixture_err("gc_fixture", e))?;
        let nonce = [0x80u8 + d as u8; NONCE_BYTES];
        let pkey = (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        let ikey = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(&bucket, &pkey, pack_bytes).await?;
        seed_store_put(&bucket, &ikey, idx_bytes).await?;
    }

    // Publish pack-dir.
    let norm_pd = normalize_pack_dir(&pd_entries);
    let pd_shards = prolly_pack_dir_shards(&norm_pd).map_err(|e| fixture_err("gc_fixture", e))?;
    let pd_metas: Vec<_> = pd_shards.iter().map(|(m, _)| m.clone()).collect();
    let pd_root = pack_dir_tree_root(&pd_metas).map_err(|e| fixture_err("gc_fixture", e))?;
    for (meta, rows) in &pd_shards {
        let k = (CatalogKey::PackDir {
            domain: Domain::Public,
            node_id: meta.node_id,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(
            &bucket,
            &k,
            encode_pack_dir_shard(rows).map_err(|e| fixture_err("gc_fixture", e))?,
        )
        .await?;
    }
    let pd_root_key = (CatalogKey::PackDir {
        domain: Domain::Public,
        node_id: pd_root,
    })
    .render()
    .map_err(|e| fixture_err("gc_fixture", e))?;
    seed_store_put(
        &bucket,
        &pd_root_key,
        encode_pack_dir_index(&pd_metas).map_err(|e| fixture_err("gc_fixture", e))?,
    )
    .await?;

    // Publish 3 historical manifests sharing the same live records + shards
    // (plus a dead tombstone row in manifest 1..3) so GC sees shared shards!
    let mut base_records = Vec::new();
    for (idx, commit_id) in root_commits.iter().enumerate() {
        let key = format!("heads/main-{idx}").into_bytes();
        base_records.push(Record {
            rkey: RecordKey {
                ns: b"refs".to_vec(),
                key: key.clone(),
                variant_id: object_id(Kind::Chunk, &key),
            },
            val: EntryValue {
                content_id: *commit_id,
                unsigned_payload_hash: object_id(Kind::Chunk, format!("u-ref-{idx}").as_bytes()),
                writer_token_id,
                metadata: Vec::new(),
                origin_claims: Vec::new(),
                attested_at: created_at,
                kind: EntryKind::Live,
            },
        });
    }
    // Add many extra filler catalog rows (pointing to live commit 0) so shards
    // are non-trivial and shared across manifests 1..=3.
    let filler = if quick { 80usize } else { 400usize };
    for i in 0..filler {
        let key = format!("nix/pkg-{i:04}").into_bytes();
        base_records.push(Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: key.clone(),
                variant_id: object_id(Kind::Chunk, &key),
            },
            val: EntryValue {
                content_id: root_commits[0],
                unsigned_payload_hash: object_id(Kind::Chunk, format!("u-nix-{i}").as_bytes()),
                writer_token_id,
                metadata: vec![0x22; 16],
                origin_claims: Vec::new(),
                attested_at: created_at,
                kind: EntryKind::Live,
            },
        });
    }

    let mut prev_mhash = GENESIS_HASH;
    for seq in 1u64..=3 {
        let mut recs = base_records.clone();
        let k = format!("nix/seq-{seq}").into_bytes();
        recs.push(Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: k.clone(),
                variant_id: object_id(Kind::Chunk, &k),
            },
            val: EntryValue {
                content_id: root_commits[0],
                unsigned_payload_hash: object_id(Kind::Chunk, format!("u-seq-{seq}").as_bytes()),
                writer_token_id,
                metadata: vec![0x33; 16],
                origin_claims: Vec::new(),
                attested_at: created_at + seq,
                kind: EntryKind::Live,
            },
        });
        let norm = normalize_records(&recs);
        let (hc, shards) =
            build_hotcache_with_shards(&norm, 16_384).map_err(|e| fixture_err("gc_fixture", e))?;
        let hc_bytes = hc.encode().map_err(|e| fixture_err("gc_fixture", e))?;
        let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("gc_fixture", e))?;
        for (nid, s_recs) in &shards {
            let skey = (CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id: *nid,
            })
            .render()
            .map_err(|e| fixture_err("gc_fixture", e))?;
            seed_store_put(
                &bucket,
                &skey,
                encode_shard(s_recs).map_err(|e| fixture_err("gc_fixture", e))?,
            )
            .await?;
        }
        let hkey = (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_digest,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(&bucket, &hkey, hc_bytes).await?;

        let m = CatalogManifest {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            seq,
            prev_seq: seq - 1,
            prev_manifest_hash: prev_mhash,
            tree_root: hc.root,
            pack_dir_root: pd_root,
            watermarks: Vec::new(),
            recall_root: RecallSet::empty().root(),
            hotcache_hash: hc_digest,
            compactor_epoch: 1,
            created_at: created_at + seq,
        };
        let mkey = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(
            &bucket,
            &mkey,
            m.encode().map_err(|e| fixture_err("gc_fixture", e))?,
        )
        .await?;
        let mut snap = Snapshot::of_manifest(&m, RecallSet::empty(), Vec::new(), Vec::new())
            .map_err(|e| fixture_err("gc_fixture", e))?;
        snap.sign(&Ed25519StrictScheme, &snap_seed)
            .map_err(|e| fixture_err("gc_fixture", e))?;
        let snap_key = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("gc_fixture", e))?;
        seed_store_put(
            &bucket,
            &snap_key,
            snap.encode().map_err(|e| fixture_err("gc_fixture", e))?,
        )
        .await?;
        prev_mhash = manifest_hash(&m).map_err(|e| fixture_err("gc_fixture", e))?;
    }

    bucket.set_now(gc_now);
    let cfg = GcConfig {
        holder: "bench-gc".to_owned(),
        timing,
        lease_term_secs: 300,
        safety_margin_secs: 60,
        dry_run: false,
        ..GcConfig::default()
    };

    Ok((bucket, cfg, gc_now))
}

async fn run_compact_gc(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "compact_gc";

    if BenchConfig::matches_str(filter, SUITE, "compact_incremental_1k") {
        let l1_n = if quick { 200 } else { 1_000 };
        let iters = if quick { 2 } else { 8 };
        let (template, cfg, now) = build_compact_fixture(l1_n, 5, 10).await?;
        out.push(
            measure_async(
                SUITE,
                "compact_incremental_1k",
                1,
                iters,
                0,
                tracker,
                || {
                    let template = template.clone();
                    let cfg = cfg.clone();
                    async move {
                        let fresh = clone_memory_bucket(&template, now).await?;
                        let counting = CountingStore::new(fresh);
                        let store = TypedStore::from_parts(counting.clone(), OpenMode::CreateSwap);
                        let clock = Arc::new(ManualClock::new(now, now));
                        let compactor = Compactor::from_store(store, clock, cfg)
                            .map_err(|e| fixture_err("compact_incremental_1k", e))?;
                        let report = compactor
                            .run_once()
                            .await
                            .map_err(|e| fixture_err("compact_incremental_1k", e))?;
                        black_box(report.records_retained);
                        Ok(counting.snapshot())
                    }
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "compact_incremental_5k") {
        let l1_n = if quick { 500 } else { 5_000 };
        let iters = if quick { 2 } else { 5 };
        let (template, cfg, now) = build_compact_fixture(l1_n, 10, 10).await?;
        out.push(
            measure_async(
                SUITE,
                "compact_incremental_5k",
                1,
                iters,
                0,
                tracker,
                || {
                    let template = template.clone();
                    let cfg = cfg.clone();
                    async move {
                        let fresh = clone_memory_bucket(&template, now).await?;
                        let counting = CountingStore::new(fresh);
                        let store = TypedStore::from_parts(counting.clone(), OpenMode::CreateSwap);
                        let clock = Arc::new(ManualClock::new(now, now));
                        let compactor = Compactor::from_store(store, clock, cfg)
                            .map_err(|e| fixture_err("compact_incremental_5k", e))?;
                        let report = compactor
                            .run_once()
                            .await
                            .map_err(|e| fixture_err("compact_incremental_5k", e))?;
                        black_box(report.records_retained);
                        Ok(counting.snapshot())
                    }
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "gc_run_cycle_chunked") {
        let iters = if quick { 2 } else { 8 };
        let (template, cfg, gc_now) = build_gc_fixture(quick).await?;
        out.push(
            measure_async(SUITE, "gc_run_cycle_chunked", 1, iters, 0, tracker, || {
                let template = template.clone();
                let cfg = cfg.clone();
                async move {
                    let fresh = clone_memory_bucket(&template, gc_now).await?;
                    let counting = CountingStore::new(fresh);
                    let store = TypedStore::from_parts(counting.clone(), OpenMode::ReadWrite);
                    let clock = Arc::new(ManualClock::new(gc_now, gc_now));
                    let nonces = Arc::new(CounterNonceSource::new([0u8; 8], 1));
                    let collector = Collector::new(store, clock, nonces, cfg);
                    let report = collector
                        .run_cycle()
                        .await
                        .map_err(|e| fixture_err("gc_run_cycle_chunked", e))?;
                    black_box((report.live_objects, report.packs_tombstoned));
                    Ok(counting.snapshot())
                }
            })
            .await?,
        );
    }

    Ok(())
}

/// Deep-clones all keys/values/timestamps of a [`MemoryBucket`] so each
/// benchmark iteration mutates an isolated identical store.
async fn clone_memory_bucket(src: &MemoryBucket, now: u64) -> Result<MemoryBucket, BenchError> {
    let entries = src
        .list_prefix("")
        .await
        .map_err(|e| fixture_err("clone_memory_bucket", e))?;
    // Seed entries at their earliest timestamps so grace checks remain accurate.
    let dst = MemoryBucket::with_clock(0, 0);
    for entry in entries {
        if let Some(res) = src
            .get(&entry.key)
            .await
            .map_err(|e| fixture_err("clone_memory_bucket", e))?
        {
            dst.set_now(entry.modified);
            let _ = dst
                .create(&entry.key, res.value)
                .await
                .map_err(|e| fixture_err("clone_memory_bucket", e))?;
        }
    }
    dst.set_now(now);
    Ok(dst)
}

#[allow(clippy::too_many_arguments)]
fn make_http_signed_request(
    method: HttpMethod,
    uri: &str,
    body: Vec<u8>,
    range_hdr: Option<&str>,
    token: &Token,
    holder: &SigningKey,
    now: u64,
    nonce: [u8; 16],
) -> Result<Request<Body>, BenchError> {
    let auth_bytes = encode_authorization_header(token).map_err(|e| fixture_err("http_req", e))?;
    let wire_method = match method {
        HttpMethod::GET => WireMethod::Get,
        HttpMethod::PUT => WireMethod::Put,
        HttpMethod::POST => WireMethod::Post,
        _ => return Err(fixture_err("http_req", "unsupported HTTP method")),
    };
    let (raw_path, raw_query) = cut_target(uri.as_bytes());
    let route = Route::parse(wire_method, raw_path, raw_query)
        .ok_or_else(|| fixture_err("http_req", "invalid route"))?;
    let authz_req = route
        .required()
        .ok_or_else(|| fixture_err("http_req", "route requires no auth"))?;
    let stub = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let env = Envelope::of(method.as_str().as_bytes(), uri.as_bytes(), &body, &stub);
    let proof = sign_proof_ed25519(token, holder, &authz_req, &env)
        .map_err(|e| fixture_err("http_req", e))?;
    let proof_hdr = proof
        .encode_header()
        .map_err(|e| fixture_err("http_req", e))?;
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(rh) = range_hdr {
        b = b.header(header::RANGE, rh);
    }
    if matches!(route, Route::WalAppend(_, _)) {
        b = b.header(header::IF_NONE_MATCH, "*");
    }
    b.body(Body::from(body))
        .map_err(|e| fixture_err("http_req", e))
}

async fn run_gateway_http(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "gateway_http";

    let any_gateway = [
        "gateway_catalog_get_c1",
        "gateway_catalog_get_c8",
        "gateway_catalog_get_c32",
        "gateway_catalog_get_touch_c8",
        "gateway_pack_get_range_c1",
        "gateway_pack_get_range_c8",
        "gateway_pack_get_range_c32",
        "gateway_wal_append_c1",
    ]
    .iter()
    .any(|name| BenchConfig::matches_str(filter, SUITE, name));
    if !any_gateway {
        return Ok(());
    }

    let now = 1_700_001_000u64;
    let bucket = MemoryBucket::with_clock(now, 0);
    let store_rec = StoreRecord::new([0xC3; 16]);
    let store_bytes = store_rec
        .encode()
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let catalog_id = store_rec.catalog_id().to_vec();
    seed_store_put(&bucket, "STORE", store_bytes.clone()).await?;

    let issuer = SigningKey::from_bytes(&[0x12; 32]);
    let holder = SigningKey::from_bytes(&[0x23; 32]);
    let touch_holder = SigningKey::from_bytes(&[0x24; 32]);
    let snap_sk = SigningKey::from_bytes(&[0x34; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x45; 32]);

    let client_token = make_token(
        &issuer,
        &holder,
        b"gw-bench-client",
        Some(b"gw-bench-writer"),
        vec![Verb::Read, Verb::Commit],
    )?;
    let touch_token = make_token(
        &issuer,
        &touch_holder,
        b"gw-touch-writer",
        Some(b"gw-touch-writer"),
        vec![Verb::Read, Verb::Commit],
    )?;
    let token_id = client_token
        .id()
        .map_err(|e| fixture_err("gateway_fixture", e))?;

    // Seed L1 catalog (500 records) + 1 MiB pack.
    let rec_n = if quick { 100 } else { 500 };
    let records = make_l1_records(rec_n, token_id);
    let hit_key_str = String::from_utf8_lossy(&records[rec_n / 2].rkey.key).into_owned();
    let (hc, shards) = build_hotcache_with_shards(&records, 32_768)
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let hc_bytes = hc.encode().map_err(|e| fixture_err("gateway_fixture", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("gateway_fixture", e))?;
    for (nid, s_recs) in &shards {
        let skey = (CatalogKey::HotcacheShard {
            domain: Domain::Public,
            node_id: *nid,
        })
        .render()
        .map_err(|e| fixture_err("gateway_fixture", e))?;
        seed_store_put(
            &bucket,
            &skey,
            encode_shard(s_recs).map_err(|e| fixture_err("gateway_fixture", e))?,
        )
        .await?;
    }
    let hkey = (CatalogKey::Hotcache {
        domain: Domain::Public,
        digest: hc_digest,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    seed_store_put(&bucket, &hkey, hc_bytes).await?;

    let pd_root = pack_dir_tree_root(&[]).map_err(|e| fixture_err("gateway_fixture", e))?;
    let manifest = CatalogManifest {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        seq: 1,
        prev_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
        tree_root: hc.root,
        pack_dir_root: pd_root,
        watermarks: Vec::new(),
        recall_root: RecallSet::empty().root(),
        hotcache_hash: hc_digest,
        compactor_epoch: 1,
        created_at: now - 10,
    };
    let mkey = (CatalogKey::Manifest {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    seed_store_put(
        &bucket,
        &mkey,
        manifest
            .encode()
            .map_err(|e| fixture_err("gateway_fixture", e))?,
    )
    .await?;

    let mut snap = Snapshot::of_manifest(&manifest, RecallSet::empty(), Vec::new(), Vec::new())
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let snap_digest = snap
        .digest()
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let skey = (CatalogKey::Snapshot {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    seed_store_put(
        &bucket,
        &skey,
        snap.encode()
            .map_err(|e| fixture_err("gateway_fixture", e))?,
    )
    .await?;

    let mut ts = Timestamp {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        snapshot_seq: 1,
        snapshot_hash: snap_digest,
        issued_at: now,
        expires_at: now + 3600,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    sign_timestamp(&ts_sk, &mut ts)?;
    let tkey = (CatalogKey::Timestamp {
        domain: Domain::Public,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    seed_store_put(
        &bucket,
        &tkey,
        ts.encode().map_err(|e| fixture_err("gateway_fixture", e))?,
    )
    .await?;

    // Seed a 1 MiB pack (64 x 16 KiB raw chunks) for PackGet Range tests.
    let mut pbuilder = PackBuilder::new();
    let chunk_n = if quick { 8usize } else { 64usize };
    for i in 0..chunk_n {
        let data = deterministic_bytes(0x5000 + i as u64, 16 * 1024);
        pbuilder
            .add(PackBody::store_raw(Kind::Chunk, data))
            .map_err(|e| fixture_err("gateway_fixture", e))?;
    }
    let pack_bytes = pbuilder
        .close()
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let pbodies = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("gateway_fixture", e))?;
    let pidx = index_for(&pack_bytes, &pbodies).map_err(|e| fixture_err("gateway_fixture", e))?;
    let pidx_bytes = encode_index(&pidx).map_err(|e| fixture_err("gateway_fixture", e))?;
    let nonce = [0x77; NONCE_BYTES];
    let pkey = (StoreKey::Pack {
        domain: Domain::Public,
        id: pack_id,
        nonce,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    let ikey = (StoreKey::Index {
        domain: Domain::Public,
        id: pack_id,
        nonce,
    })
    .render()
    .map_err(|e| fixture_err("gateway_fixture", e))?;
    seed_store_put(&bucket, &pkey, pack_bytes).await?;
    seed_store_put(&bucket, &ikey, pidx_bytes).await?;

    // Build standard TerranedService (without access touches).
    let counting = CountingStore::new(bucket.clone());
    let mut cfg = TerranedConfig::new(
        store_bytes.clone(),
        vec![issuer.verifying_key().to_bytes().to_vec()],
    );
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];

    let store = TypedStore::from_parts(DynStore(Arc::new(counting.clone())), OpenMode::ReadWrite);
    let clock = Arc::new(ManualClock::new(now, now));
    let nonces = Arc::new(CounterNonceSource::new([0u8; 8], 1));
    let service = TerranedService::open(cfg.clone(), store, clock, nonces)
        .await
        .map_err(|e| fixture_err("gateway_fixture", e))?;
    let router = build_router(service);

    let catalog_uri = format!("/v1/public/catalog/nix/{hit_key_str}");
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pack_id));
    let nonce_seq = Arc::new(AtomicU64::new(1));

    for (name, conc) in [
        ("gateway_catalog_get_c1", 1usize),
        ("gateway_catalog_get_c8", if quick { 4 } else { 8 }),
        ("gateway_catalog_get_c32", if quick { 8 } else { 32 }),
    ] {
        if BenchConfig::matches_str(filter, SUITE, name) {
            let iters = if quick { 2 } else { 15 };
            out.push(
                measure_async(SUITE, name, 1, iters, 0, tracker, || {
                    let router = router.clone();
                    let counting = counting.clone();
                    let uri = catalog_uri.clone();
                    let tok = client_token.clone();
                    let h = holder.clone();
                    let nseq = Arc::clone(&nonce_seq);
                    async move {
                        counting.reset_counters();
                        let mut set = JoinSet::new();
                        for _ in 0..conc {
                            let r = router.clone();
                            let u = uri.clone();
                            let t = tok.clone();
                            let hk = h.clone();
                            let n = nseq.fetch_add(1, Ordering::Relaxed);
                            let mut nb = [0u8; 16];
                            nb[..8].copy_from_slice(&n.to_le_bytes());
                            set.spawn(async move {
                                let req = make_http_signed_request(
                                    HttpMethod::GET,
                                    &u,
                                    Vec::new(),
                                    None,
                                    &t,
                                    &hk,
                                    now,
                                    nb,
                                )?;
                                let resp = r
                                    .oneshot(req)
                                    .await
                                    .map_err(|e| fixture_err("gateway_catalog_get", e))?;
                                if resp.status() != StatusCode::OK {
                                    return Err(fixture_err(
                                        "gateway_catalog_get",
                                        format!("expected 200, got {}", resp.status()),
                                    ));
                                }
                                let body = resp
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(|e| fixture_err("gateway_catalog_get", e))?
                                    .to_bytes();
                                black_box(body.len());
                                Ok::<(), BenchError>(())
                            });
                        }
                        while let Some(res) = set.join_next().await {
                            res.map_err(|e| fixture_err("gateway_catalog_get", e))??;
                        }
                        Ok(counting.snapshot())
                    }
                })
                .await?,
            );
        }
    }

    // CatalogGet with `ns = "access"` touch emission enabled.
    if BenchConfig::matches_str(filter, SUITE, "gateway_catalog_get_touch_c8") {
        let touch_bucket = clone_memory_bucket(&bucket, now).await?;
        let touch_counting = CountingStore::new(touch_bucket);
        let mut touch_cfg = cfg.clone();
        touch_cfg.access_touch_bundle = Some(TokenBundle {
            token: touch_token,
            secret_key: touch_holder.to_bytes().to_vec(),
        });
        let touch_store = TypedStore::from_parts(
            DynStore(Arc::new(touch_counting.clone())),
            OpenMode::ReadWrite,
        );
        let touch_service = TerranedService::open(
            touch_cfg,
            touch_store,
            Arc::new(ManualClock::new(now, now)),
            Arc::new(CounterNonceSource::new([0u8; 8], 100)),
        )
        .await
        .map_err(|e| fixture_err("gateway_catalog_get_touch_c8", e))?;
        let touch_router = build_router(touch_service);

        let conc = if quick { 4usize } else { 8usize };
        let iters = if quick { 2 } else { 10 };
        out.push(
            measure_async(
                SUITE,
                "gateway_catalog_get_touch_c8",
                1,
                iters,
                0,
                tracker,
                || {
                    let router = touch_router.clone();
                    let counting = touch_counting.clone();
                    let uri = catalog_uri.clone();
                    let tok = client_token.clone();
                    let h = holder.clone();
                    let nseq = Arc::clone(&nonce_seq);
                    async move {
                        counting.reset_counters();
                        let mut set = JoinSet::new();
                        for _ in 0..conc {
                            let r = router.clone();
                            let u = uri.clone();
                            let t = tok.clone();
                            let hk = h.clone();
                            let n = nseq.fetch_add(1, Ordering::Relaxed);
                            let mut nb = [0u8; 16];
                            nb[..8].copy_from_slice(&n.to_le_bytes());
                            set.spawn(async move {
                                let req = make_http_signed_request(
                                    HttpMethod::GET,
                                    &u,
                                    Vec::new(),
                                    None,
                                    &t,
                                    &hk,
                                    now,
                                    nb,
                                )?;
                                let resp = r
                                    .oneshot(req)
                                    .await
                                    .map_err(|e| fixture_err("gateway_catalog_get_touch_c8", e))?;
                                if resp.status() != StatusCode::OK {
                                    return Err(fixture_err(
                                        "gateway_catalog_get_touch_c8",
                                        format!("expected 200, got {}", resp.status()),
                                    ));
                                }
                                let body = resp
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(|e| fixture_err("gateway_catalog_get_touch_c8", e))?
                                    .to_bytes();
                                black_box(body.len());
                                Ok::<(), BenchError>(())
                            });
                        }
                        while let Some(res) = set.join_next().await {
                            res.map_err(|e| fixture_err("gateway_catalog_get_touch_c8", e))??;
                        }
                        Ok(counting.snapshot())
                    }
                },
            )
            .await?,
        );
    }

    for (name, conc) in [
        ("gateway_pack_get_range_c1", 1usize),
        ("gateway_pack_get_range_c8", if quick { 4 } else { 8 }),
        ("gateway_pack_get_range_c32", if quick { 8 } else { 32 }),
    ] {
        if BenchConfig::matches_str(filter, SUITE, name) {
            let iters = if quick { 2 } else { 15 };
            let range_bytes = 16_384u64;
            out.push(
                measure_async(
                    SUITE,
                    name,
                    1,
                    iters,
                    range_bytes * (conc as u64),
                    tracker,
                    || {
                        let router = router.clone();
                        let counting = counting.clone();
                        let uri = pack_uri.clone();
                        let tok = client_token.clone();
                        let h = holder.clone();
                        let nseq = Arc::clone(&nonce_seq);
                        async move {
                            counting.reset_counters();
                            let mut set = JoinSet::new();
                            for _ in 0..conc {
                                let r = router.clone();
                                let u = uri.clone();
                                let t = tok.clone();
                                let hk = h.clone();
                                let n = nseq.fetch_add(1, Ordering::Relaxed);
                                let mut nb = [0u8; 16];
                                nb[..8].copy_from_slice(&n.to_le_bytes());
                                set.spawn(async move {
                                    let req = make_http_signed_request(
                                        HttpMethod::GET,
                                        &u,
                                        Vec::new(),
                                        Some("bytes=8-16391"),
                                        &t,
                                        &hk,
                                        now,
                                        nb,
                                    )?;
                                    let resp = r
                                        .oneshot(req)
                                        .await
                                        .map_err(|e| fixture_err("gateway_pack_get_range", e))?;
                                    if resp.status() != StatusCode::PARTIAL_CONTENT {
                                        return Err(fixture_err(
                                            "gateway_pack_get_range",
                                            format!("expected 206, got {}", resp.status()),
                                        ));
                                    }
                                    let body = resp
                                        .into_body()
                                        .collect()
                                        .await
                                        .map_err(|e| fixture_err("gateway_pack_get_range", e))?
                                        .to_bytes();
                                    black_box(body.len());
                                    Ok::<(), BenchError>(())
                                });
                            }
                            while let Some(res) = set.join_next().await {
                                res.map_err(|e| fixture_err("gateway_pack_get_range", e))??;
                            }
                            Ok(counting.snapshot())
                        }
                    },
                )
                .await?,
            );
        }
    }

    if BenchConfig::matches_str(filter, SUITE, "gateway_wal_append_c1") {
        let wal_bucket = clone_memory_bucket(&bucket, now).await?;
        let wal_counting = CountingStore::new(wal_bucket);
        let wal_store = TypedStore::from_parts(
            DynStore(Arc::new(wal_counting.clone())),
            OpenMode::ReadWrite,
        );
        let wal_service = TerranedService::open(
            cfg,
            wal_store,
            Arc::new(ManualClock::new(now, now)),
            Arc::new(CounterNonceSource::new([0u8; 8], 200)),
        )
        .await
        .map_err(|e| fixture_err("gateway_wal_append_c1", e))?;
        let wal_router = build_router(wal_service);

        let wal_seq = Arc::new(AtomicU64::new(1));
        let prev_wal = Arc::new(tokio::sync::Mutex::new(GENESIS_HASH));
        let iters = if quick { 3 } else { 20 };

        out.push(
            measure_async(SUITE, "gateway_wal_append_c1", 1, iters, 0, tracker, || {
                let router = wal_router.clone();
                let counting = wal_counting.clone();
                let tok = client_token.clone();
                let h = holder.clone();
                let cid = catalog_id.clone();
                let nseq = Arc::clone(&nonce_seq);
                let wseq = Arc::clone(&wal_seq);
                let pwal = Arc::clone(&prev_wal);
                async move {
                    let seq = wseq.fetch_add(1, Ordering::Relaxed);
                    let mut prev_guard = pwal.lock().await;
                    let entry = WalEntry {
                        ns: b"nix".to_vec(),
                        key: format!("wal-bench/k-{seq:05}").into_bytes(),
                        content_id: object_id(Kind::Chunk, &seq.to_le_bytes()),
                        metadata: vec![0x7E; 24],
                        attested_at: now,
                        kind: EntryKind::Live,
                    };
                    let (seg, seg_hash) = make_signed_wal_segment(
                        &cid,
                        &Domain::Public,
                        b"gw-bench-writer",
                        seq,
                        *prev_guard,
                        1,
                        &tok,
                        &h,
                        vec![entry],
                    )?;
                    let body = seg
                        .encode()
                        .map_err(|e| fixture_err("gateway_wal_append_c1", e))?;
                    let uri = "/v1/public/wal/gw-bench-writer".to_owned();
                    let n = nseq.fetch_add(1, Ordering::Relaxed);
                    let mut nb = [0u8; 16];
                    nb[..8].copy_from_slice(&n.to_le_bytes());
                    let req = make_http_signed_request(
                        HttpMethod::POST,
                        &uri,
                        body,
                        None,
                        &tok,
                        &h,
                        now,
                        nb,
                    )?;
                    counting.reset_counters();
                    let resp = router
                        .oneshot(req)
                        .await
                        .map_err(|e| fixture_err("gateway_wal_append_c1", e))?;
                    if resp.status() != StatusCode::CREATED && resp.status() != StatusCode::OK {
                        return Err(fixture_err(
                            "gateway_wal_append_c1",
                            format!("unexpected status {}", resp.status()),
                        ));
                    }
                    *prev_guard = seg_hash;
                    Ok(counting.snapshot())
                }
            })
            .await?,
        );
    }

    Ok(())
}

fn make_edge_signed_request(
    token: &Token,
    holder: &SigningKey,
    method: &[u8],
    raw_target: &[u8],
    req_authz: &AuthzRequest,
    now: u64,
    nonce_num: u64,
) -> Result<EdgeHttpRequest, BenchError> {
    let auth_hdr = encode_authorization_header(token).map_err(|e| fixture_err("edge_req", e))?;
    let mut nonce = vec![0u8; 16];
    nonce[..8].copy_from_slice(&nonce_num.to_le_bytes());
    let dummy = Proof {
        timestamp: now,
        nonce,
        signature: vec![0u8; 64],
    };
    let env = Envelope::of(method, raw_target, b"", &dummy);
    let proof = sign_proof_ed25519(token, holder, req_authz, &env)
        .map_err(|e| fixture_err("edge_req", e))?;
    let proof_hdr = proof
        .encode_header()
        .map_err(|e| fixture_err("edge_req", e))?;
    Ok(EdgeHttpRequest {
        method: method.to_vec(),
        raw_target: raw_target.to_vec(),
        authorization: Some(auth_hdr),
        terrane_proof: Some(proof_hdr),
        terrane_selector: None,
        range: None,
        invalid_range: false,
        body: Vec::new(),
    })
}

async fn run_edge_rtt(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "edge_rtt";

    if ![
        "edge_catalog_get_hit",
        "edge_catalog_get_miss",
        "edge_pack_get",
    ]
    .iter()
    .any(|n| BenchConfig::matches_str(filter, SUITE, n))
    {
        return Ok(());
    }

    let now = 1_700_002_000u64;
    let issuer = SigningKey::from_bytes(&[0x15; 32]);
    let holder = SigningKey::from_bytes(&[0x25; 32]);
    let snap_sk = SigningKey::from_bytes(&[0x35; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x45; 32]);
    let endorser_sk = SigningKey::from_bytes(&[0x55; 32]);

    let store_rec = StoreRecord::new([0xE4; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    let reader_token = make_token(&issuer, &holder, b"edge-reader", None, vec![Verb::Read])?;
    let writer_token_id = object_id(Kind::Token, b"edge-writer");

    let mut objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    objects.insert(
        "STORE".to_owned(),
        store_rec
            .encode()
            .map_err(|e| fixture_err("edge_fixture", e))?,
    );

    // Populate M = 10 historical manifests + matching snapshots + `_latest` hint.
    let rec_n = if quick { 100 } else { 500 };
    let records = make_l1_records(rec_n, writer_token_id);
    let hit_rec = records[rec_n / 2].clone();
    let hit_key_str = String::from_utf8_lossy(&hit_rec.rkey.key).into_owned();
    let (hc, shards) =
        build_hotcache_with_shards(&records, 65_536).map_err(|e| fixture_err("edge_fixture", e))?;
    let hc_bytes = hc.encode().map_err(|e| fixture_err("edge_fixture", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("edge_fixture", e))?;
    for (nid, s_recs) in &shards {
        let skey = (CatalogKey::HotcacheShard {
            domain: Domain::Public,
            node_id: *nid,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?;
        objects.insert(
            skey,
            encode_shard(s_recs).map_err(|e| fixture_err("edge_fixture", e))?,
        );
    }
    objects.insert(
        (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_digest,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?,
        hc_bytes,
    );

    // Populate R = 5 recalls (2 global + 3 domain) unrelated to hit_rec.
    let mut all_recalls = Vec::new();
    for r in 0..5u64 {
        let entry = RecallEntry {
            target: RecallTarget::ContentDigest(object_id(
                Kind::Chunk,
                format!("recalled-{r}").as_bytes(),
            )),
            reason: b"bench-recall".to_vec(),
            recalled_at: now - 100 + r,
        };
        let rbytes = entry.encode().map_err(|e| fixture_err("edge_fixture", e))?;
        let rid = Digest::new(*blake3::hash(&rbytes).as_bytes());
        let rkey = if r < 2 {
            CatalogKey::GlobalRecall { id: rid }
        } else {
            CatalogKey::Recall {
                domain: Domain::Public,
                id: rid,
            }
        }
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?;
        objects.insert(rkey, rbytes);
        all_recalls.push(entry);
    }
    let recall_set = RecallSet {
        entries: canonicalize_recalls(&all_recalls),
    };

    let pd_root = pack_dir_tree_root(&[]).map_err(|e| fixture_err("edge_fixture", e))?;
    let mut prev_hash = GENESIS_HASH;
    let mut latest_manifest_bytes = Vec::new();
    let mut latest_snap_digest = GENESIS_HASH;
    for seq in 1u64..=10 {
        let m = CatalogManifest {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            seq,
            prev_seq: seq - 1,
            prev_manifest_hash: prev_hash,
            tree_root: hc.root,
            pack_dir_root: pd_root,
            watermarks: Vec::new(),
            recall_root: recall_set.root(),
            hotcache_hash: hc_digest,
            compactor_epoch: 1,
            created_at: now - 20 + seq,
        };
        let mbytes = m.encode().map_err(|e| fixture_err("edge_fixture", e))?;
        let mkey = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?;
        objects.insert(mkey, mbytes.clone());

        let mut snap = Snapshot::of_manifest(&m, recall_set.clone(), Vec::new(), Vec::new())
            .map_err(|e| fixture_err("edge_fixture", e))?;
        snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
            .map_err(|e| fixture_err("edge_fixture", e))?;
        let sdigest = snap.digest().map_err(|e| fixture_err("edge_fixture", e))?;
        let skey = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?;
        objects.insert(
            skey,
            snap.encode().map_err(|e| fixture_err("edge_fixture", e))?,
        );

        prev_hash = manifest_hash(&m).map_err(|e| fixture_err("edge_fixture", e))?;
        latest_manifest_bytes = mbytes;
        latest_snap_digest = sdigest;
    }

    // Write `_latest` hint and signed `Timestamp`.
    let latest_key = (CatalogKey::ManifestLatest {
        domain: Domain::Public,
    })
    .render()
    .map_err(|e| fixture_err("edge_fixture", e))?;
    objects.insert(latest_key, latest_manifest_bytes);

    let mut ts = Timestamp {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        snapshot_seq: 10,
        snapshot_hash: latest_snap_digest,
        issued_at: now,
        expires_at: now + 3600,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    sign_timestamp(&ts_sk, &mut ts)?;
    objects.insert(
        (CatalogKey::Timestamp {
            domain: Domain::Public,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?,
        ts.encode().map_err(|e| fixture_err("edge_fixture", e))?,
    );

    // Populate E = 20 endorsements across 20 distinct content_ids (index 0 matches hit_rec).
    for e_idx in 0..20usize {
        let rec = if e_idx == 0 {
            &hit_rec
        } else {
            &records[e_idx % records.len()]
        };
        let target_cid = if e_idx == 0 {
            rec.val.content_id
        } else {
            object_id(Kind::Chunk, format!("other-endorsed-{e_idx}").as_bytes())
        };
        let mut end = Endorsement {
            target: DigestTarget {
                catalog_id: catalog_id.clone(),
                domain: Domain::Public,
                ns: b"nix".to_vec(),
                key: rec.rkey.key.clone(),
                content_id: target_cid,
                closure_digest: None,
            },
            label_key: b"qa".to_vec(),
            label_value: b"passed".to_vec(),
            expires_at: Some(now + 86_400),
            endorser: endorser_sk.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
        };
        let pre = end.preimage().map_err(|e| fixture_err("edge_fixture", e))?;
        end.signature = endorser_sk.sign(&pre).to_bytes().to_vec();
        let ebytes = end.encode().map_err(|e| fixture_err("edge_fixture", e))?;
        let eid = Digest::new(*blake3::hash(&ebytes).as_bytes());
        let ekey = (CatalogKey::Endorsement {
            domain: Domain::Public,
            target_digest: target_cid,
            id: eid,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?;
        objects.insert(ekey, ebytes);
    }

    // Populate 1 pack + sibling index for PackGet.
    let mut pbuilder = PackBuilder::new();
    pbuilder
        .add(PackBody::store_raw(
            Kind::Chunk,
            deterministic_bytes(0x6001, 4096),
        ))
        .map_err(|e| fixture_err("edge_fixture", e))?;
    let pack_bytes = pbuilder
        .close()
        .map_err(|e| fixture_err("edge_fixture", e))?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let pbodies = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("edge_fixture", e))?;
    let pidx = index_for(&pack_bytes, &pbodies).map_err(|e| fixture_err("edge_fixture", e))?;
    let pidx_bytes = encode_index(&pidx).map_err(|e| fixture_err("edge_fixture", e))?;
    let nonce = [0x99; NONCE_BYTES];
    objects.insert(
        (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?,
        pack_bytes,
    );
    objects.insert(
        (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("edge_fixture", e))?,
        pidx_bytes,
    );

    let bucket = CountingEdgeBucket::new(objects);
    let sigv4 = SigV4Config {
        endpoint: "https://s3.example.test".to_owned(),
        bucket: "terrane-bench".to_owned(),
        region: "us-east-1".to_owned(),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        session_token: None,
        path_style: true,
    };
    let mut cfg = EdgeRuntimeConfig::new(
        "https://home.example.test".to_owned(),
        vec![issuer.verifying_key().to_bytes().to_vec()],
        sigv4,
    );
    cfg.catalog_id = catalog_id;
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];

    let runtime = EdgeRuntime::new(cfg, bucket.clone());
    let nonce_counter = Arc::new(AtomicU64::new(1));

    if BenchConfig::matches_str(filter, SUITE, "edge_catalog_get_hit") {
        let target = format!("/v1/public/catalog/nix/{hit_key_str}");
        let route = Route::parse(WireMethod::Get, target.as_bytes(), b"")
            .ok_or_else(|| fixture_err("edge_catalog_get_hit", "invalid route"))?;
        let authz = route
            .required()
            .ok_or_else(|| fixture_err("edge_catalog_get_hit", "no authz"))?;
        let iters = if quick { 3 } else { 30 };
        out.push(
            measure_async(SUITE, "edge_catalog_get_hit", 1, iters, 0, tracker, || {
                let runtime = runtime.clone();
                let bucket = bucket.clone();
                let tok = reader_token.clone();
                let h = holder.clone();
                let tgt = target.clone();
                let az = authz.clone();
                let nc = Arc::clone(&nonce_counter);
                async move {
                    let req = make_edge_signed_request(
                        &tok,
                        &h,
                        b"GET",
                        tgt.as_bytes(),
                        &az,
                        now,
                        nc.fetch_add(1, Ordering::Relaxed),
                    )?;
                    bucket.reset_counters();
                    let resp = runtime
                        .handle(now, &req)
                        .await
                        .map_err(|e| fixture_err("edge_catalog_get_hit", e))?;
                    if resp.status != 200 {
                        return Err(fixture_err(
                            "edge_catalog_get_hit",
                            format!("expected 200, got {}", resp.status),
                        ));
                    }
                    black_box(resp.body.len());
                    Ok(bucket.snapshot())
                }
            })
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "edge_catalog_get_miss") {
        // Key falls inside an existing shard's [min_key, max_key] interval so
        // Bloom-filter short-circuiting directly avoids a shard GET.
        let target = "/v1/public/catalog/nix/pkg/05/nonexistent-edge-key".to_owned();
        let route = Route::parse(WireMethod::Get, target.as_bytes(), b"")
            .ok_or_else(|| fixture_err("edge_catalog_get_miss", "invalid route"))?;
        let authz = route
            .required()
            .ok_or_else(|| fixture_err("edge_catalog_get_miss", "no authz"))?;
        let iters = if quick { 3 } else { 30 };
        out.push(
            measure_async(SUITE, "edge_catalog_get_miss", 1, iters, 0, tracker, || {
                let runtime = runtime.clone();
                let bucket = bucket.clone();
                let tok = reader_token.clone();
                let h = holder.clone();
                let tgt = target.clone();
                let az = authz.clone();
                let nc = Arc::clone(&nonce_counter);
                async move {
                    let req = make_edge_signed_request(
                        &tok,
                        &h,
                        b"GET",
                        tgt.as_bytes(),
                        &az,
                        now,
                        nc.fetch_add(1, Ordering::Relaxed),
                    )?;
                    bucket.reset_counters();
                    let resp = runtime
                        .handle(now, &req)
                        .await
                        .map_err(|e| fixture_err("edge_catalog_get_miss", e))?;
                    if resp.status != 404 && resp.status != 421 {
                        return Err(fixture_err(
                            "edge_catalog_get_miss",
                            format!("expected 404 or 421, got {}", resp.status),
                        ));
                    }
                    Ok(bucket.snapshot())
                }
            })
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "edge_pack_get") {
        let target = format!("/v1/public/packs/{}", format_digest(&pack_id));
        let route = Route::parse(WireMethod::Get, target.as_bytes(), b"")
            .ok_or_else(|| fixture_err("edge_pack_get", "invalid route"))?;
        let authz = route
            .required()
            .ok_or_else(|| fixture_err("edge_pack_get", "no authz"))?;
        let iters = if quick { 3 } else { 30 };
        out.push(
            measure_async(SUITE, "edge_pack_get", 1, iters, 0, tracker, || {
                let runtime = runtime.clone();
                let bucket = bucket.clone();
                let tok = reader_token.clone();
                let h = holder.clone();
                let tgt = target.clone();
                let az = authz.clone();
                let nc = Arc::clone(&nonce_counter);
                async move {
                    let req = make_edge_signed_request(
                        &tok,
                        &h,
                        b"GET",
                        tgt.as_bytes(),
                        &az,
                        now,
                        nc.fetch_add(1, Ordering::Relaxed),
                    )?;
                    bucket.reset_counters();
                    let resp = runtime
                        .handle(now, &req)
                        .await
                        .map_err(|e| fixture_err("edge_pack_get", e))?;
                    if resp.status != 307 {
                        return Err(fixture_err(
                            "edge_pack_get",
                            format!("expected 307, got {}", resp.status),
                        ));
                    }
                    Ok(bucket.snapshot())
                }
            })
            .await?,
        );
    }

    Ok(())
}

struct BenchFuseEnv;

impl FuseEnv for BenchFuseEnv {
    fn obtain(&mut self, _lease: u64, _sealed_id: &Digest) -> Option<u64> {
        Some(1)
    }

    fn read(&mut self, _descriptor: u64, _offset: u64, size: usize) -> Vec<u8> {
        vec![0u8; size.min(4096)]
    }
}

fn build_deep_tree(dirs: usize, files_per_dir: usize) -> (Node, Vec<Vec<Vec<u8>>>) {
    let mut root_entries = Vec::with_capacity(dirs);
    let mut sample_paths = Vec::with_capacity(dirs * files_per_dir);

    for d in 0..dirs {
        let dir_name = format!("dir-{d:03}").into_bytes();
        let sub_name = b"sub".to_vec();
        let mut sub_entries = Vec::with_capacity(files_per_dir);
        for f in 0..files_per_dir {
            let fname = format!("file-{f:04}.dat").into_bytes();
            let id = object_id(
                Kind::Chunk,
                &[dir_name.as_slice(), fname.as_slice()].concat(),
            );
            sub_entries.push((
                fname.clone(),
                Node::File {
                    executable: false,
                    size: 4096 + (f as u64),
                    content: ContentRef::Inline(id),
                },
            ));
            sample_paths.push(vec![dir_name.clone(), sub_name.clone(), fname]);
        }
        root_entries.push((
            dir_name,
            Node::Dir(vec![(sub_name, Node::Dir(sub_entries))]),
        ));
    }

    (Node::Dir(root_entries), sample_paths)
}

fn run_host_stack(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "host_stack";

    if ![
        "index_view_locate_5k",
        "fuse_lookup_5k",
        "fuse_getattr_5k",
        "fuse_readdirplus_5k",
    ]
    .iter()
    .any(|n| BenchConfig::matches_str(filter, SUITE, n))
    {
        return Ok(());
    }

    let (dirs, files_per_dir) = if quick {
        (10usize, 50usize)
    } else {
        (50usize, 100usize)
    };
    let (tree, sample_paths) = build_deep_tree(dirs, files_per_dir);
    let idx_bytes = IndexBuilder::compile(&tree, |cref| match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    })
    .map_err(|e| fixture_err("host_stack", e))?;
    let view = IndexView::validate_mount(&idx_bytes).map_err(|e| fixture_err("host_stack", e))?;

    if BenchConfig::matches_str(filter, SUITE, "index_view_locate_5k") {
        let iters = if quick { 50 } else { 5_000 };
        let mut cursor = 0usize;
        out.push(measure_sync(
            SUITE,
            "index_view_locate_5k",
            if quick { 5 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let p = &sample_paths[cursor % sample_paths.len()];
                cursor = cursor.wrapping_add(1);
                let found = view.locate(black_box(p));
                black_box(found);
                Ok(())
            },
        )?);
    }

    let fcfg = FuseConfig {
        mode: ReaderMode::Pinned,
        lease: 1,
        passthrough: false,
        uid: 0,
        gid: 0,
        for_writable_lower: false,
    };

    // Pre-populate FuseState with all `dir-XXX/sub` inodes and file inodes.
    let mut env = BenchFuseEnv;
    let mut state = FuseState::start();
    let mut sub_inos = Vec::with_capacity(dirs);
    let mut file_inos = Vec::with_capacity(sample_paths.len());
    let mut lookup_pairs = Vec::with_capacity(sample_paths.len());

    for d in 0..dirs {
        let dname = format!("dir-{d:03}").into_bytes();
        let FuseReply::Entry { ino: d_ino, .. } = fuse_step(
            &view,
            &fcfg,
            &mut env,
            &mut state,
            FuseRequest::Lookup {
                parent: ROOT_INO,
                name: dname,
            },
        ) else {
            return Err(fixture_err("host_stack", "root lookup failed"));
        };
        let FuseReply::Entry { ino: s_ino, .. } = fuse_step(
            &view,
            &fcfg,
            &mut env,
            &mut state,
            FuseRequest::Lookup {
                parent: d_ino,
                name: b"sub".to_vec(),
            },
        ) else {
            return Err(fixture_err("host_stack", "sub lookup failed"));
        };
        sub_inos.push(s_ino);
        for f in 0..files_per_dir {
            let fname = format!("file-{f:04}.dat").into_bytes();
            let FuseReply::Entry { ino: f_ino, .. } = fuse_step(
                &view,
                &fcfg,
                &mut env,
                &mut state,
                FuseRequest::Lookup {
                    parent: s_ino,
                    name: fname.clone(),
                },
            ) else {
                return Err(fixture_err("host_stack", "file lookup failed"));
            };
            file_inos.push(f_ino);
            lookup_pairs.push((s_ino, fname));
        }
    }

    if BenchConfig::matches_str(filter, SUITE, "fuse_lookup_5k") {
        let iters = if quick { 50 } else { 5_000 };
        let mut cursor = 0usize;
        out.push(measure_sync(
            SUITE,
            "fuse_lookup_5k",
            if quick { 5 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let (parent, name) = &lookup_pairs[cursor % lookup_pairs.len()];
                cursor = cursor.wrapping_add(1);
                let reply = fuse_step(
                    &view,
                    &fcfg,
                    &mut env,
                    &mut state,
                    FuseRequest::Lookup {
                        parent: *parent,
                        name: name.clone(),
                    },
                );
                black_box(reply);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "fuse_getattr_5k") {
        let iters = if quick { 50 } else { 5_000 };
        let mut cursor = 0usize;
        out.push(measure_sync(
            SUITE,
            "fuse_getattr_5k",
            if quick { 5 } else { 200 },
            iters,
            0,
            tracker,
            || {
                let ino = file_inos[cursor % file_inos.len()];
                cursor = cursor.wrapping_add(1);
                let reply = fuse_step(
                    &view,
                    &fcfg,
                    &mut env,
                    &mut state,
                    FuseRequest::Getattr { ino },
                );
                black_box(reply);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SUITE, "fuse_readdirplus_5k") {
        let dir_ino = sub_inos[0];
        let FuseReply::Opened { handle, .. } = fuse_step(
            &view,
            &fcfg,
            &mut env,
            &mut state,
            FuseRequest::Opendir { ino: dir_ino },
        ) else {
            return Err(fixture_err("fuse_readdirplus_5k", "opendir failed"));
        };
        let iters = if quick { 10 } else { 300 };
        out.push(measure_sync(
            SUITE,
            "fuse_readdirplus_5k",
            if quick { 2 } else { 20 },
            iters,
            0,
            tracker,
            || {
                let reply = fuse_step(
                    &view,
                    &fcfg,
                    &mut env,
                    &mut state,
                    FuseRequest::Readdirplus {
                        ino: dir_ino,
                        handle,
                        offset: 0,
                        size: 32 * 1024,
                    },
                );
                black_box(reply);
                Ok(())
            },
        )?);
    }

    Ok(())
}

/// Benchmarks `DirectObjectLoader` demand-driven range checkout of 1 target
/// commit+tree+file from a store holding 20 MiB of unrelated packs (2 MiB in
/// `--quick` mode), reporting exact GET bytes, `get_range` calls, and peak heap.
async fn run_cli_demand(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "cli_demand";
    const BENCH: &str = "cli_demand_checkout_vs_store";
    if !BenchConfig::matches_str(filter, SUITE, BENCH) {
        return Ok(());
    }

    let bucket = MemoryBucket::with_clock(1_700_000_000, 0);
    let store_rec = StoreRecord::new([0xD5; 16]);
    let _ = bucket
        .create(
            "STORE",
            Bytes::from(store_rec.encode().map_err(|e| fixture_err(BENCH, e))?),
        )
        .await
        .map_err(|e| fixture_err(BENCH, e))?;

    // Populate unrelated bulk packs (20 MiB full, 2 MiB quick) so eager
    // `load_all_objects` would download & buffer the entire store.
    let unrelated_pack_count: usize = if quick { 2 } else { 20 };
    for p in 0..unrelated_pack_count {
        let mut builder = PackBuilder::new();
        for c in 0..4usize {
            let chunk = deterministic_bytes((p as u64) * 31 + c as u64 + 1, 256 * 1024);
            builder
                .add(PackBody::store_raw(Kind::Chunk, chunk))
                .map_err(|e| fixture_err(BENCH, e))?;
        }
        let pack_bytes = builder.close().map_err(|e| fixture_err(BENCH, e))?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let idx = index_of(&pack_bytes).map_err(|e| fixture_err(BENCH, e))?;
        let idx_bytes = encode_index(&idx).map_err(|e| fixture_err(BENCH, e))?;
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[0..8].copy_from_slice(&(p as u64 + 1).to_le_bytes());
        let pkey = StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        }
        .render()
        .map_err(|e| fixture_err(BENCH, e))?;
        let ikey = StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        }
        .render()
        .map_err(|e| fixture_err(BENCH, e))?;
        let _ = bucket
            .create(&pkey, Bytes::from(pack_bytes))
            .await
            .map_err(|e| fixture_err(BENCH, e))?;
        let _ = bucket
            .create(&ikey, Bytes::from(idx_bytes))
            .await
            .map_err(|e| fixture_err(BENCH, e))?;
    }

    // Create 1 small target commit + 1-file Prolly tree + 4 KiB inline chunk.
    let target_payload = deterministic_bytes(999, 4 * 1024);
    let target_chunk_id = object_id(Kind::Chunk, &target_payload);
    let target_cref = ContentRef::Inline(target_chunk_id);
    let leaf = StoredNode::Leaf(vec![(
        b"README.md".to_vec(),
        StoredEntry::File {
            content: target_cref,
            size: target_payload.len() as u64,
            executable: false,
        },
    )]);
    let leaf_bytes = encode_node(&leaf).map_err(|e| fixture_err(BENCH, e))?;
    let leaf_id = object_id(Kind::Node, &leaf_bytes);

    let signer_sk = SigningKey::from_bytes(&[0x77; 32]);
    let unsigned = StoredCommit {
        tree: leaf_id,
        parents: Vec::new(),
        author: "bench".to_owned(),
        time: 1_700_000_000,
        message: "target".to_owned(),
        token: Digest::ZERO,
        signer: signer_sk.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    let signed = sign_commit(&Ed25519StrictScheme, &signer_sk.to_bytes(), &unsigned)
        .map_err(|e| fixture_err(BENCH, e))?;
    let commit_bytes = encode_commit(&signed).map_err(|e| fixture_err(BENCH, e))?;
    let commit_id = object_id(Kind::Commit, &commit_bytes);

    // Seal data pack (target chunk) + metadata pack (leaf node + commit).
    for (tag, bodies) in [
        (
            100u64,
            vec![PackBody::store_raw(Kind::Chunk, target_payload.clone())],
        ),
        (
            101u64,
            vec![
                PackBody::store_raw(Kind::Node, leaf_bytes),
                PackBody::store_raw(Kind::Commit, commit_bytes),
            ],
        ),
    ] {
        let mut builder = PackBuilder::new();
        for body in bodies {
            builder.add(body).map_err(|e| fixture_err(BENCH, e))?;
        }
        let pack_bytes = builder.close().map_err(|e| fixture_err(BENCH, e))?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let idx = index_of(&pack_bytes).map_err(|e| fixture_err(BENCH, e))?;
        let idx_bytes = encode_index(&idx).map_err(|e| fixture_err(BENCH, e))?;
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[0..8].copy_from_slice(&tag.to_le_bytes());
        let pkey = StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        }
        .render()
        .map_err(|e| fixture_err(BENCH, e))?;
        let ikey = StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        }
        .render()
        .map_err(|e| fixture_err(BENCH, e))?;
        let _ = bucket
            .create(&pkey, Bytes::from(pack_bytes))
            .await
            .map_err(|e| fixture_err(BENCH, e))?;
        let _ = bucket
            .create(&ikey, Bytes::from(idx_bytes))
            .await
            .map_err(|e| fixture_err(BENCH, e))?;
    }

    let iters = if quick { 2 } else { 20 };
    let warmup = if quick { 1 } else { 3 };

    out.push(
        measure_async(
            SUITE,
            BENCH,
            warmup,
            iters,
            target_payload.len() as u64,
            tracker,
            || {
                let c = CountingStore::new(bucket.clone());
                let s: Arc<dyn ObjectStore> = Arc::new(c.clone());
                async move {
                    let catalog = Arc::new(CatalogClient::new(s, CatalogClientConfig::default()));
                    let state = catalog
                        .resolve_domain(&Domain::Public)
                        .await
                        .map_err(|e| fixture_err(BENCH, e))?;
                    let reader =
                        DemandPackReader::new(Arc::clone(&catalog), DEFAULT_OBJECT_CACHE_BYTES);
                    let commit_raw = reader
                        .get_object_in_state(&state, Kind::Commit, commit_id)
                        .await
                        .map_err(|e| fixture_err(BENCH, e))?
                        .ok_or_else(|| fixture_err(BENCH, "commit missing"))?;
                    let commit = decode_commit(&commit_raw).map_err(|e| fixture_err(BENCH, e))?;
                    let tree = load_tree_demand(BENCH, &reader, &state, commit.tree).await?;
                    let bytes = read_content_demand(BENCH, &reader, &state, target_cref).await?;
                    black_box((tree, bytes.len()));
                    Ok(c.snapshot())
                }
            },
        )
        .await?,
    );

    Ok(())
}

/// In-memory [`UpstreamFetcher`] used by `host_cache_seal_pipeline` so
/// parallel chunk fetching and multi-worker sealing are benchmarked cleanly.
struct MapUpstreamFetcher {
    objects: BTreeMap<(Kind, Digest), Bytes>,
}

#[async_trait]
impl UpstreamFetcher for MapUpstreamFetcher {
    async fn fetch_blob(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(self.objects.get(&(kind, *id)).cloned())
    }
}

async fn run_host_cache_seal_pipeline(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "host_cache_seal_pipeline";
    let want_chunked = BenchConfig::matches_str(filter, SUITE, "host_cache_seal_16chunks");
    let want_concurrent = BenchConfig::matches_str(filter, SUITE, "host_seal_concurrent_8files");
    if !want_chunked && !want_concurrent {
        return Ok(());
    }

    let root = tempfile::tempdir()?;
    prepare_cache_directory_layout(root.path()).map_err(|e| fixture_err(SUITE, e))?;
    let sock_dir = tempfile::tempdir()?;
    let sock_path = sock_dir.path().join("seal.sock");
    let listener = UnixListener::bind(&sock_path)?;

    let sealer = Arc::new(
        Sealer::open_for_tests_without_kernel_verity(root.path())
            .map_err(|e| fixture_err(SUITE, e))?,
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let sealer_srv = Arc::clone(&sealer);
    let srv_thread = std::thread::spawn(move || {
        serve_listener_until(&listener, None, &sealer_srv, &shutdown_srv)
    });

    let file_len: usize = if quick { 1024 * 1024 } else { 4 * 1024 * 1024 };
    let iters_chunked: usize = if quick { 2 } else { 5 };
    let warmup_chunked: usize = 1;
    let total_chunked_files = warmup_chunked + iters_chunked;

    let conc_files: usize = 8;
    let conc_file_len: usize = if quick { 32 * 1024 } else { 128 * 1024 };
    let iters_conc: usize = if quick { 2 } else { 5 };
    let warmup_conc: usize = 1;
    let total_conc_rounds = warmup_conc + iters_conc;

    let mut objects: BTreeMap<(Kind, Digest), Bytes> = BTreeMap::new();
    let mut chunked_targets: Vec<(ContentRef, Digest)> = Vec::with_capacity(total_chunked_files);
    for fidx in 0..total_chunked_files {
        let seed = 0xAA00_0000 + (fidx as u64) * 1024;
        let full = deterministic_bytes(seed, file_len);
        let (cref, objs) = store_file(&full).map_err(|e| fixture_err(SUITE, e))?;
        for obj in objs {
            objects.insert((obj.kind, obj.id), Bytes::from(obj.body));
        }
        chunked_targets.push((cref, file_id(&full)));
    }

    let mut conc_rounds: Vec<Vec<(ContentRef, Digest)>> = Vec::with_capacity(total_conc_rounds);
    for ridx in 0..total_conc_rounds {
        let mut round = Vec::with_capacity(conc_files);
        for cidx in 0..conc_files {
            let seed = 0xBB00_0000 + (ridx as u64) * 64 + (cidx as u64);
            let bytes = deterministic_bytes(seed, conc_file_len);
            let cid = object_id(Kind::Chunk, &bytes);
            let fid = file_id(&bytes);
            objects.insert((Kind::Chunk, cid), Bytes::from(bytes));
            round.push((ContentRef::Inline(cid), fid));
        }
        conc_rounds.push(round);
    }

    let upstream: Arc<dyn UpstreamFetcher> = Arc::new(MapUpstreamFetcher { objects });
    let client = SealerClient::connect(&sock_path, None).map_err(|e| fixture_err(SUITE, e))?;
    let clock = Arc::new(ManualHostClock::new(1_000));
    let daemon = Arc::new(
        HostCacheDaemon::open(
            HostCacheConfig::new(root.path().to_path_buf(), 512 * 1024 * 1024, 60),
            client,
            upstream,
            clock,
        )
        .map_err(|e| fixture_err(SUITE, e))?,
    );
    daemon
        .startup_recover(false)
        .await
        .map_err(|e| fixture_err(SUITE, e))?;

    if want_chunked {
        let cursor = Arc::new(AtomicU64::new(0));
        let targets = Arc::new(chunked_targets);
        out.push(
            measure_async(
                SUITE,
                "host_cache_seal_16chunks",
                warmup_chunked,
                iters_chunked,
                file_len as u64,
                tracker,
                || {
                    let daemon = Arc::clone(&daemon);
                    let targets = Arc::clone(&targets);
                    let idx = cursor.fetch_add(1, Ordering::Relaxed) as usize;
                    async move {
                        let (cref, fid) = targets[idx % targets.len()];
                        let info = daemon
                            .seal_from_content_ref(cref, fid)
                            .await
                            .map_err(|e| fixture_err("host_cache_seal_16chunks", e))?;
                        black_box(info);
                        Ok(crate::metrics::IoCountersSnapshot::default())
                    }
                },
            )
            .await?,
        );
    }

    if want_concurrent {
        let cursor = Arc::new(AtomicU64::new(0));
        let rounds = Arc::new(conc_rounds);
        out.push(
            measure_async(
                SUITE,
                "host_seal_concurrent_8files",
                warmup_conc,
                iters_conc,
                (conc_files * conc_file_len) as u64,
                tracker,
                || {
                    let daemon = Arc::clone(&daemon);
                    let rounds = Arc::clone(&rounds);
                    let idx = cursor.fetch_add(1, Ordering::Relaxed) as usize;
                    async move {
                        let round = &rounds[idx % rounds.len()];
                        let mut set = JoinSet::new();
                        for &(cref, fid) in round {
                            let d = Arc::clone(&daemon);
                            set.spawn(async move { d.seal_from_content_ref(cref, fid).await });
                        }
                        while let Some(joined) = set.join_next().await {
                            let info = joined
                                .map_err(|e| fixture_err("host_seal_concurrent_8files", e))?
                                .map_err(|e| fixture_err("host_seal_concurrent_8files", e))?;
                            black_box(info);
                        }
                        Ok(crate::metrics::IoCountersSnapshot::default())
                    }
                },
            )
            .await?,
        );
    }

    drop(daemon);
    shutdown.store(true, Ordering::Release);
    let _ = srv_thread.join();
    Ok(())
}

fn load_tree_demand<'a>(
    bench: &'static str,
    reader: &'a DemandPackReader<dyn ObjectStore>,
    state: &'a ResolvedDomainCatalog,
    root_id: Digest,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Node, BenchError>> + Send + 'a>> {
    Box::pin(async move {
        let mut entries = Vec::new();
        let mut stack = vec![root_id];
        while let Some(node_id) = stack.pop() {
            let raw = reader
                .get_object_in_state(state, Kind::Node, node_id)
                .await
                .map_err(|e| fixture_err(bench, e))?
                .ok_or_else(|| fixture_err(bench, "missing tree node"))?;
            match decode_node(&raw).map_err(|e| fixture_err(bench, e))? {
                StoredNode::Leaf(items) => {
                    for (name, entry) in items {
                        let node = match entry {
                            StoredEntry::File {
                                executable,
                                size,
                                content,
                            } => Node::File {
                                content,
                                size,
                                executable,
                            },
                            StoredEntry::Symlink(target) => Node::Symlink(target),
                            StoredEntry::Dir(child_id) => {
                                load_tree_demand(bench, reader, state, child_id).await?
                            }
                        };
                        entries.push((name, node));
                    }
                }
                StoredNode::Inner { children, .. } => {
                    for child in children.into_iter().rev() {
                        stack.push(child.id);
                    }
                }
            }
        }
        Ok(Node::Dir(entries))
    })
}

async fn read_content_demand(
    bench: &'static str,
    reader: &DemandPackReader<dyn ObjectStore>,
    state: &ResolvedDomainCatalog,
    content_ref: ContentRef,
) -> Result<Vec<u8>, BenchError> {
    match content_ref {
        ContentRef::Inline(id) => reader
            .get_object_in_state(state, Kind::Chunk, id)
            .await
            .map_err(|e| fixture_err(bench, e))?
            .map(|b| b.to_vec())
            .ok_or_else(|| fixture_err(bench, "missing inline chunk")),
        ContentRef::Chunked(manifest_id) => {
            let raw = reader
                .get_object_in_state(state, Kind::Manifest, manifest_id)
                .await
                .map_err(|e| fixture_err(bench, e))?
                .ok_or_else(|| fixture_err(bench, "missing manifest"))?;
            let manifest = CborManifestCodec
                .decode(&raw)
                .map_err(|e| fixture_err(bench, e))?;
            let mut out = Vec::with_capacity(usize::try_from(manifest.size).unwrap_or(0));
            for (chunk_id, _) in manifest.chunks {
                let chunk = reader
                    .get_object_in_state(state, Kind::Chunk, chunk_id)
                    .await
                    .map_err(|e| fixture_err(bench, e))?
                    .ok_or_else(|| fixture_err(bench, "missing chunk"))?;
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
    }
}

async fn run_cli_ingest_checkout_stream(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "cli_ingest_checkout_stream";
    const BENCH: &str = "cli_ingest_checkout_stream";
    if !BenchConfig::matches_str(filter, SUITE, BENCH) {
        return Ok(());
    }

    let file_count: usize = if quick { 2 } else { 4 };
    let file_len: usize = if quick { 256 * 1024 } else { 512 * 1024 };
    let total_bytes = (file_count * file_len) as u64;

    let src_dir = tempfile::tempdir()?;
    for i in 0..file_count {
        let data = deterministic_bytes(0xCC00_0000 + i as u64, file_len);
        std::fs::write(src_dir.path().join(format!("blob_{i:02}.bin")), &data)?;
    }

    let iters = if quick { 2 } else { 5 };
    let warmup = 1usize;

    out.push(
        measure_async(SUITE, BENCH, warmup, iters, total_bytes, tracker, || {
            let src_path = src_dir.path().to_path_buf();
            async move {
                let bucket = MemoryBucket::with_clock(1_700_000_000, 0);
                let counting = CountingStore::new(bucket);
                let store_arc: Arc<dyn ObjectStore> = Arc::new(counting.clone());

                // 1. Streaming `PackFlag`-separated, `SEAL_AT`-bounded ingest.
                let mut pending_objs = Vec::new();
                let found = scan_directory(&src_path, |bytes| {
                    let (cref, objs) = store_file(bytes)
                        .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))?;
                    pending_objs.extend(objs);
                    Ok(cref)
                })
                .map_err(|e| fixture_err(BENCH, e))?;

                let tree = ingest_root(&found).map_err(|_| fixture_err(BENCH, "ingest_root"))?;
                let tree_id = root_id(&tree).map_err(|e| fixture_err(BENCH, e))?;
                let mut writer = StreamingPackWriter::for_main_packs(
                    Arc::clone(&store_arc),
                    Arc::new(CounterNonceSource::new([0u8; 8], 1)),
                    Domain::Public,
                )
                .with_seal_at(1024 * 1024);
                for obj in pending_objs {
                    writer
                        .add_object(obj.kind, &obj.body)
                        .await
                        .map_err(|e| fixture_err(BENCH, e))?;
                }
                for obj in written_nodes(&tree).map_err(|e| fixture_err(BENCH, e))? {
                    writer
                        .add_object(obj.kind, &obj.body)
                        .await
                        .map_err(|e| fixture_err(BENCH, e))?;
                }
                let _ = writer.finish().await.map_err(|e| fixture_err(BENCH, e))?;

                // 2. Demand-driven chunk-by-chunk streaming checkout.
                let dst_dir = tempfile::tempdir()?;
                let catalog = Arc::new(CatalogClient::new(
                    Arc::clone(&store_arc),
                    CatalogClientConfig::default(),
                ));
                let state = Arc::new(
                    catalog
                        .resolve_domain(&Domain::Public)
                        .await
                        .map_err(|e| fixture_err(BENCH, e))?,
                );
                let reader = Arc::new(DemandPackReader::new(
                    Arc::clone(&catalog),
                    DEFAULT_OBJECT_CACHE_BYTES,
                ));
                let loaded_tree = load_tree_demand(BENCH, &reader, &state, tree_id).await?;
                let dst_path = dst_dir.path().to_path_buf();
                let handle = tokio::runtime::Handle::current();
                let ops = tokio::task::spawn_blocking(move || {
                    use std::io::Write as _;
                    execute_checkout_streaming(&dst_path, &loaded_tree, |cref, file| {
                        let bytes = handle
                            .block_on(read_content_demand(BENCH, &reader, &state, *cref))
                            .map_err(|e| terrane_checkout::CheckoutError::Content(e.to_string()))?;
                        file.write_all(&bytes)
                            .map_err(|e| terrane_checkout::CheckoutError::Content(e.to_string()))?;
                        Ok(bytes.len() as u64)
                    })
                })
                .await
                .map_err(|e| fixture_err(BENCH, e))?
                .map_err(|e| fixture_err(BENCH, e))?;
                black_box(ops.len());
                Ok(counting.snapshot())
            }
        })
        .await?,
    );

    Ok(())
}

async fn run_fs_store_create_burst(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    const SUITE: &str = "fs_store";
    const BENCH: &str = "fs_store_create_burst";
    if !BenchConfig::matches_str(filter, SUITE, BENCH) {
        return Ok(());
    }

    let obj_count: usize = if quick { 40 } else { 200 };
    let payload = Bytes::from(deterministic_bytes(0xDD00_0001, 4096));
    let iters = if quick { 2 } else { 5 };
    let warmup = 1usize;

    out.push(
        measure_async(
            SUITE,
            BENCH,
            warmup,
            iters,
            (obj_count * payload.len()) as u64,
            tracker,
            || {
                let payload = payload.clone();
                async move {
                    let dir = tempfile::tempdir()?;
                    let store = FsStore::open(dir.path()).map_err(|e| fixture_err(BENCH, e))?;
                    let counting = CountingStore::new(store);
                    for i in 0..obj_count {
                        let key = format!("public/packs/00/obj-{i:04}.idx");
                        let _ = counting
                            .create(&key, payload.clone())
                            .await
                            .map_err(|e| fixture_err(BENCH, e))?;
                    }
                    Ok(counting.snapshot())
                }
            },
        )
        .await?,
    );

    Ok(())
}
