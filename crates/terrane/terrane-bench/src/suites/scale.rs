//! Production hot-path and large-scale benchmarks covering:
//!
//! - `edge_extended`: [`EdgeRuntime`] batch `POST /v1/public/presign` and
//!   `_latest`-hint-miss `CatalogGet` fallback (`LIST manifests/`) over
//!   [`CountingEdgeBucket`].
//! - `authz_replay`: [`authorize`] + strict Ed25519 proof verification and
//!   single-threaded / 8-thread concurrent [`ShardedReplayCache`] throughput.
//! - `host_cache_scale`: [`IndexedQueues`] `O(1)` S3-FIFO eviction at 16,384
//!   entries and [`HostCacheDaemon`] 16,384-key durable lease lifecycle.
//! - `scale_compact_gc`: 50,000-entry `terrane-compact` retention + Prolly
//!   pack-dir construction and 1,000-manifest [`Collector::run_cycle`] over
//!   [`CountingStore`].

use std::collections::BTreeMap;
use std::hint::black_box;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Grant, Pattern, Proof, RootBlock,
    ShardedReplayCache, Token, Verb, WRITER_ID_CLAIM_KEY, authorize, encode_authorization_header,
    issue_token_ed25519, sign_proof_ed25519,
};
use terrane_cached::{
    CacheDaemonError, HostCacheConfig, HostCacheDaemon, HostClock, IndexedQueues, ManualHostClock,
    SealerClient, UpstreamFetcher, prepare_cache_directory_layout,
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
use terrane_catalog::provenance::Variant;
use terrane_catalog::recall::{RecallSet, Snapshot, Timestamp};
use terrane_catalog::retention::{
    AccessTouch, NsRetention, RetentionPolicy, plan_compaction_retention_indexed,
};
use terrane_catalog::wal::{EntryKind, GENESIS_HASH};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_edge::sigv4::SigV4Config;
use terrane_edge::{EdgeHttpRequest, EdgeRuntime, EdgeRuntimeConfig};
use terrane_format::commit::Ed25519StrictScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::records::StoreRecord;
use terrane_gc::{CatalogTiming, Collector, GcConfig};
use terrane_pack::{PackBody, PackBuilder, PackScanner, encode_index, index_for};
use terrane_seal::{Sealer, serve_listener_until};
use terrane_store::{
    CounterNonceSource, ManualClock, MemoryBucket, ObjectStore, OpenMode, TypedStore,
};
use terrane_wire::body::{PresignRange, decode_presign_response, encode_presign_request};
use terrane_wire::route::{Method as WireMethod, Route, cut_target};

use crate::counting::{CountingEdgeBucket, CountingStore};
use crate::metrics::{AllocTracker, BenchMeasurement, IoCountersSnapshot};
use crate::suites::{BenchConfig, BenchError, deterministic_bytes, measure_async, measure_sync};

const EDGE_EXT_SUITE: &str = "edge_extended";
const AUTHZ_SUITE: &str = "authz_replay";
const HOST_SCALE_SUITE: &str = "host_cache_scale";
const SCALE_GC_SUITE: &str = "scale_compact_gc";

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
    verbs: Vec<Verb>,
) -> Result<Token, BenchError> {
    let pat = Pattern::parse_utf8("**")
        .ok_or_else(|| fixture_err("make_token", "invalid catch-all pattern"))?;
    issue_token_ed25519(
        issuer,
        RootBlock {
            subject: subject.to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: pat,
                verbs,
            }],
            claims: vec![
                (b"origin.ci".to_vec(), b"bench".to_vec()),
                (WRITER_ID_CLAIM_KEY.to_vec(), subject.to_vec()),
            ],
            holder: holder.verifying_key().to_bytes().to_vec(),
            expiry: 2_000_000_000,
        },
    )
    .map_err(|e| fixture_err("make_token", e))
}

fn sign_timestamp(ts_sk: &SigningKey, ts: &mut Timestamp) -> Result<(), BenchError> {
    ts.signer = ts_sk.verifying_key().to_bytes().to_vec();
    let pre = ts.preimage().map_err(|e| fixture_err("sign_ts", e))?;
    ts.signature = ts_sk.sign(&pre).to_bytes().to_vec();
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. `terrane-edge` `/presign` & `_latest`-miss fallback
// ---------------------------------------------------------------------------

struct EdgeExtendedFixture {
    bucket: CountingEdgeBucket,
    runtime: EdgeRuntime<CountingEdgeBucket>,
    token: Token,
    holder: SigningKey,
    hit_key: String,
    pack_ids: Vec<Digest>,
    now: u64,
}

/// Captured I/O and outcome metrics from probing [`EdgeRuntime`] on both
/// `POST /v1/public/presign` and `_latest`-hint-miss `CatalogGet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeProbeReport {
    /// HTTP status returned by `POST /v1/public/presign`.
    pub presign_status: u16,
    /// Number of presigned URLs decoded from the `/presign` response.
    pub presign_links: usize,
    /// Exact bucket I/O counters for the `/presign` call.
    pub presign_io: IoCountersSnapshot,
    /// HTTP status returned by the `_latest`-miss `CatalogGet`.
    pub latest_miss_status: u16,
    /// Exact bucket I/O counters for the `_latest`-miss `CatalogGet`.
    pub latest_miss_io: IoCountersSnapshot,
}

fn make_edge_signed_req(
    token: &Token,
    holder: &SigningKey,
    method: &[u8],
    raw_target: &[u8],
    body: Vec<u8>,
    now: u64,
    nonce_id: u64,
) -> Result<EdgeHttpRequest, BenchError> {
    let auth_hdr = encode_authorization_header(token).map_err(|e| fixture_err("edge_req", e))?;
    let wire_method = WireMethod::parse(method)
        .ok_or_else(|| fixture_err("edge_req", "unsupported HTTP method"))?;
    let (p, q) = cut_target(raw_target);
    let route = Route::parse(wire_method, p, q)
        .ok_or_else(|| fixture_err("edge_req", "unrecognized route"))?;
    let authz_req = route.required().unwrap_or(AuthzRequest {
        domain: Domain::Public,
        ref_name: None,
        verb: Verb::Read,
    });
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&nonce_id.to_le_bytes());
    let stub = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let env = Envelope::of(method, raw_target, &body, &stub);
    let proof = sign_proof_ed25519(token, holder, &authz_req, &env)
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
        body,
    })
}

fn build_edge_extended_fixture(
    num_packs: usize,
    include_latest_hint: bool,
) -> Result<EdgeExtendedFixture, BenchError> {
    let now = 1_700_060_000u64;
    let store_rec = StoreRecord::new([0xD1; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    let issuer = SigningKey::from_bytes(&[0xD2; 32]);
    let holder = SigningKey::from_bytes(&[0xD3; 32]);
    let snap_sk = SigningKey::from_bytes(&[0xD4; 32]);
    let ts_sk = SigningKey::from_bytes(&[0xD5; 32]);
    let token = make_token(&issuer, &holder, b"edge-scale", vec![Verb::Read])?;
    let writer_token_id = token.id().map_err(|e| fixture_err("edge_ext", e))?;

    let mut objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    objects.insert(
        "STORE".to_owned(),
        store_rec.encode().map_err(|e| fixture_err("edge_ext", e))?,
    );

    // Seed `num_packs` packs + pack-dir Prolly tree so `/presign` resolves
    // pack locations directly via the signed pack-dir without scanning `packs/`.
    let mut pack_ids = Vec::with_capacity(num_packs);
    let mut pd_entries = Vec::with_capacity(num_packs);
    let mut records = Vec::with_capacity(num_packs.max(16));
    for i in 0..num_packs {
        let mut pb = PackBuilder::new();
        let data = deterministic_bytes(0xD000 + i as u64, 2048);
        let chunk_id = object_id(Kind::Chunk, &data);
        pb.add(PackBody::store_raw(Kind::Chunk, data))
            .map_err(|e| fixture_err("edge_ext", e))?;
        let pack_bytes = pb.close().map_err(|e| fixture_err("edge_ext", e))?;
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let scanned = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("edge_ext", e))?;
        let idx = index_for(&pack_bytes, &scanned).map_err(|e| fixture_err("edge_ext", e))?;
        let idx_bytes = encode_index(&idx).map_err(|e| fixture_err("edge_ext", e))?;
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());

        let pkey = (StoreKey::Pack {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        let ikey = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(pkey, pack_bytes);
        objects.insert(ikey, idx_bytes);
        pack_ids.push(pack_id);
        pd_entries.push((
            chunk_id,
            PackDirEntry {
                location: PackLocation::Main {
                    domain: Domain::Public,
                    pack_id,
                    nonce: nonce.to_vec(),
                },
                offset: 0,
                len: 2048,
            },
        ));

        let key = format!("pkg/p-{i:04}").into_bytes();
        records.push(Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: key.clone(),
                variant_id: object_id(Kind::Chunk, format!("vid-{i}").as_bytes()),
            },
            val: EntryValue {
                content_id: chunk_id,
                unsigned_payload_hash: object_id(Kind::Chunk, format!("uph-{i}").as_bytes()),
                writer_token_id,
                metadata: vec![0x5A; 24],
                origin_claims: vec![(b"origin.ci".to_vec(), b"bench".to_vec())],
                attested_at: now - 100 + i as u64,
                kind: EntryKind::Live,
            },
        });
    }

    let norm_records = normalize_records(&records);
    let hit_key = String::from_utf8_lossy(&norm_records[0].rkey.key).into_owned();
    let (hc, shards) = build_hotcache_with_shards(&norm_records, 65_536)
        .map_err(|e| fixture_err("edge_ext", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("edge_ext", e))?;
    for (nid, s_recs) in &shards {
        let skey = (CatalogKey::HotcacheShard {
            domain: Domain::Public,
            node_id: *nid,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(
            skey,
            encode_shard(s_recs).map_err(|e| fixture_err("edge_ext", e))?,
        );
    }
    objects.insert(
        (CatalogKey::Hotcache {
            domain: Domain::Public,
            digest: hc_digest,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?,
        hc.encode().map_err(|e| fixture_err("edge_ext", e))?,
    );

    let norm_pd = normalize_pack_dir(&pd_entries);
    let pd_shards = prolly_pack_dir_shards(&norm_pd).map_err(|e| fixture_err("edge_ext", e))?;
    let pd_metas: Vec<_> = pd_shards.iter().map(|(meta, _)| meta.clone()).collect();
    let pd_root = pack_dir_tree_root(&pd_metas).map_err(|e| fixture_err("edge_ext", e))?;
    for (meta, entries) in &pd_shards {
        let key = (CatalogKey::PackDir {
            domain: Domain::Public,
            node_id: meta.node_id,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(
            key,
            encode_pack_dir_shard(entries).map_err(|e| fixture_err("edge_ext", e))?,
        );
    }
    let pd_idx_key = (CatalogKey::PackDir {
        domain: Domain::Public,
        node_id: pd_root,
    })
    .render()
    .map_err(|e| fixture_err("edge_ext", e))?;
    objects.insert(
        pd_idx_key,
        encode_pack_dir_index(&pd_metas).map_err(|e| fixture_err("edge_ext", e))?,
    );

    // Seed 5 historical manifests (seq 1..=5) with signed snapshots.
    let mut prev_hash = GENESIS_HASH;
    let mut latest_mbytes = Vec::new();
    let mut latest_snap_digest = GENESIS_HASH;
    for seq in 1u64..=5 {
        let m = CatalogManifest {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            seq,
            prev_seq: seq - 1,
            prev_manifest_hash: prev_hash,
            tree_root: hc.root,
            pack_dir_root: pd_root,
            watermarks: Vec::new(),
            recall_root: RecallSet::empty().root(),
            hotcache_hash: hc_digest,
            compactor_epoch: 1,
            created_at: now - 30 + seq,
        };
        let mbytes = m.encode().map_err(|e| fixture_err("edge_ext", e))?;
        let mkey = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(mkey, mbytes.clone());

        let mut snap = Snapshot::of_manifest(&m, RecallSet::empty(), Vec::new(), Vec::new())
            .map_err(|e| fixture_err("edge_ext", e))?;
        snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
            .map_err(|e| fixture_err("edge_ext", e))?;
        let sdig = snap.digest().map_err(|e| fixture_err("edge_ext", e))?;
        let skey = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(skey, snap.encode().map_err(|e| fixture_err("edge_ext", e))?);

        prev_hash = manifest_hash(&m).map_err(|e| fixture_err("edge_ext", e))?;
        latest_mbytes = mbytes;
        latest_snap_digest = sdig;
    }

    if include_latest_hint {
        let latest_key = (CatalogKey::ManifestLatest {
            domain: Domain::Public,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?;
        objects.insert(latest_key, latest_mbytes);
    }

    let mut ts = Timestamp {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        snapshot_seq: 5,
        snapshot_hash: latest_snap_digest,
        issued_at: now,
        expires_at: now + 3_600,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    sign_timestamp(&ts_sk, &mut ts)?;
    objects.insert(
        (CatalogKey::Timestamp {
            domain: Domain::Public,
        })
        .render()
        .map_err(|e| fixture_err("edge_ext", e))?,
        ts.encode().map_err(|e| fixture_err("edge_ext", e))?,
    );

    let sigv4 = SigV4Config {
        endpoint: "https://s3.bench.internal".to_owned(),
        bucket: "terrane-bench".to_owned(),
        region: "us-east-1".to_owned(),
        access_key_id: "AKIA_BENCH_EDGE".to_owned(),
        secret_access_key: "secret-bench-key-0123456789".to_owned(),
        session_token: None,
        path_style: true,
    };
    let mut cfg = EdgeRuntimeConfig::new(
        "https://home.bench.internal".to_owned(),
        vec![issuer.verifying_key().to_bytes().to_vec()],
        sigv4,
    );
    cfg.catalog_id = catalog_id;
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];

    let bucket = CountingEdgeBucket::new(objects);
    let runtime = EdgeRuntime::new(cfg, bucket.clone());
    Ok(EdgeExtendedFixture {
        bucket,
        runtime,
        token,
        holder,
        hit_key,
        pack_ids,
        now,
    })
}

/// Probes [`EdgeRuntime`] on both a batch `POST /v1/public/presign` (with
/// `_latest` present) and a `_latest`-hint-miss `CatalogGet` (exercising
/// `LIST manifests/` fallback), returning exact statuses and I/O counters.
///
/// # Errors
///
/// Returns [`BenchError`] on fixture construction or wire decode failure.
pub async fn probe_edge_presign_and_latest_miss(
    batch_size: usize,
) -> Result<EdgeProbeReport, BenchError> {
    let fix_presign = build_edge_extended_fixture(batch_size, true)?;
    let ranges: Vec<PresignRange> = fix_presign
        .pack_ids
        .iter()
        .map(|id| PresignRange::for_digest(*id, 0, 512))
        .collect();
    let presign_body =
        encode_presign_request(&ranges).map_err(|e| fixture_err("edge_presign", e))?;
    let presign_req = make_edge_signed_req(
        &fix_presign.token,
        &fix_presign.holder,
        b"POST",
        b"/v1/public/presign",
        presign_body,
        fix_presign.now,
        1,
    )?;
    fix_presign.bucket.reset_counters();
    let presign_resp = fix_presign
        .runtime
        .handle(fix_presign.now, &presign_req)
        .await
        .map_err(|e| fixture_err("edge_presign", e))?;
    let presign_io = fix_presign.bucket.snapshot();
    let links = if presign_resp.status == 200 {
        decode_presign_response(&presign_resp.body)
            .map_err(|e| fixture_err("edge_presign", e))?
            .len()
    } else {
        0
    };

    let fix_miss = build_edge_extended_fixture(4, false)?;
    let target = format!("/v1/public/catalog/nix/{}", fix_miss.hit_key);
    let get_req = make_edge_signed_req(
        &fix_miss.token,
        &fix_miss.holder,
        b"GET",
        target.as_bytes(),
        Vec::new(),
        fix_miss.now,
        2,
    )?;
    fix_miss.bucket.reset_counters();
    let miss_resp = fix_miss
        .runtime
        .handle(fix_miss.now, &get_req)
        .await
        .map_err(|e| fixture_err("edge_latest_miss", e))?;
    let latest_miss_io = fix_miss.bucket.snapshot();

    Ok(EdgeProbeReport {
        presign_status: presign_resp.status,
        presign_links: links,
        presign_io,
        latest_miss_status: miss_resp.status,
        latest_miss_io,
    })
}

async fn run_edge_extended(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    if BenchConfig::matches_str(filter, EDGE_EXT_SUITE, "edge_presign_batch_8") {
        let fix = build_edge_extended_fixture(8, true)?;
        let ranges: Vec<PresignRange> = fix
            .pack_ids
            .iter()
            .map(|id| PresignRange::for_digest(*id, 0, 512))
            .collect();
        let body = encode_presign_request(&ranges).map_err(|e| fixture_err("edge_presign", e))?;
        let req = make_edge_signed_req(
            &fix.token,
            &fix.holder,
            b"POST",
            b"/v1/public/presign",
            body,
            fix.now,
            10,
        )?;
        let iters = if quick { 4 } else { 40 };
        out.push(
            measure_async(
                EDGE_EXT_SUITE,
                "edge_presign_batch_8",
                1,
                iters,
                (fix.pack_ids.len() * 32) as u64,
                tracker,
                || async {
                    fix.bucket.reset_counters();
                    let resp = fix
                        .runtime
                        .handle(fix.now, &req)
                        .await
                        .map_err(|e| fixture_err("edge_presign_batch_8", e))?;
                    if resp.status != 200 {
                        return Err(fixture_err(
                            "edge_presign_batch_8",
                            format!("expected 200, got {}", resp.status),
                        ));
                    }
                    Ok(fix.bucket.snapshot())
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, EDGE_EXT_SUITE, "edge_catalog_get_latest_miss") {
        let fix = build_edge_extended_fixture(4, false)?;
        let target = format!("/v1/public/catalog/nix/{}", fix.hit_key);
        let req = make_edge_signed_req(
            &fix.token,
            &fix.holder,
            b"GET",
            target.as_bytes(),
            Vec::new(),
            fix.now,
            11,
        )?;
        let iters = if quick { 4 } else { 40 };
        out.push(
            measure_async(
                EDGE_EXT_SUITE,
                "edge_catalog_get_latest_miss",
                1,
                iters,
                64,
                tracker,
                || async {
                    fix.bucket.reset_counters();
                    let resp = fix
                        .runtime
                        .handle(fix.now, &req)
                        .await
                        .map_err(|e| fixture_err("edge_catalog_get_latest_miss", e))?;
                    if resp.status != 200 {
                        return Err(fixture_err(
                            "edge_catalog_get_latest_miss",
                            format!("expected 200, got {}", resp.status),
                        ));
                    }
                    Ok(fix.bucket.snapshot())
                },
            )
            .await?,
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. `terrane-authz` & `ShardedReplayCache` throughput
// ---------------------------------------------------------------------------

fn run_authz_replay(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    let issuer = SigningKey::from_bytes(&[0xE1; 32]);
    let holder = SigningKey::from_bytes(&[0xE2; 32]);
    let issuers = vec![issuer.verifying_key().to_bytes().to_vec()];
    let token = make_token(
        &issuer,
        &holder,
        b"authz-bench",
        vec![Verb::Read, Verb::Commit],
    )?;
    let now = 1_700_070_000u64;
    let authz_req = AuthzRequest {
        domain: Domain::Public,
        ref_name: Some(vec![b"catalog".to_vec(), b"nix".to_vec(), b"pkg".to_vec()]),
        verb: Verb::Read,
    };
    let stub = Proof {
        timestamp: now,
        nonce: vec![0xAB; 16],
        signature: Vec::new(),
    };
    let env = Envelope::of(b"GET", b"/v1/public/catalog/nix/pkg", &[], &stub);
    let proof = sign_proof_ed25519(&token, &holder, &authz_req, &env)
        .map_err(|e| fixture_err("authz_replay", e))?;

    if BenchConfig::matches_str(filter, AUTHZ_SUITE, "authz_authorize_ed25519_and_replay_1t") {
        let batch = if quick { 32usize } else { 256usize };
        let iters = if quick { 3 } else { 20 };
        let cache = ShardedReplayCache::new(65_536, 30);
        let nonce_seq = AtomicU64::new(1);
        let scheme = Ed25519TokenScheme::new(&env);

        out.push(measure_sync(
            AUTHZ_SUITE,
            "authz_authorize_ed25519_and_replay_1t",
            1,
            iters,
            (batch * 64) as u64,
            tracker,
            || {
                for _ in 0..batch {
                    let ok =
                        authorize(&scheme, &issuers, now, &token, &authz_req, &proof.signature);
                    if !ok {
                        return Err(fixture_err(
                            "authz_authorize_ed25519_and_replay_1t",
                            "token authorization failed",
                        ));
                    }
                    let id = nonce_seq.fetch_add(1, Ordering::Relaxed);
                    let mut nonce = [0u8; 16];
                    nonce[..8].copy_from_slice(&id.to_le_bytes());
                    let accepted = cache.accepts(now, now, &nonce);
                    let recorded = cache.record(now, now, nonce.to_vec());
                    black_box((accepted, recorded));
                }
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, AUTHZ_SUITE, "sharded_replay_concurrent_8t") {
        let threads = 8usize;
        let ops_per_thread = if quick { 256usize } else { 2_048usize };
        let iters = if quick { 3 } else { 15 };
        let base_nonce = AtomicU64::new(1);

        out.push(measure_sync(
            AUTHZ_SUITE,
            "sharded_replay_concurrent_8t",
            1,
            iters,
            (threads * ops_per_thread * 16) as u64,
            tracker,
            || {
                let cache = Arc::new(ShardedReplayCache::new(65_536, 30));
                let start_id =
                    base_nonce.fetch_add((threads * ops_per_thread) as u64, Ordering::Relaxed);
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(threads);
                    for t in 0..threads {
                        let c = Arc::clone(&cache);
                        let t_base = start_id + (t * ops_per_thread) as u64;
                        handles.push(scope.spawn(move || {
                            let mut hits = 0u64;
                            for i in 0..ops_per_thread {
                                let mut nonce = [0u8; 16];
                                nonce[..8].copy_from_slice(&(t_base + i as u64).to_le_bytes());
                                nonce[8..16].copy_from_slice(&(t as u64).to_le_bytes());
                                if c.accepts(now, now, &nonce) && c.record(now, now, nonce.to_vec())
                                {
                                    hits += 1;
                                }
                            }
                            hits
                        }));
                    }
                    let mut total = 0u64;
                    for h in handles {
                        total += h.join().map_err(|_| {
                            fixture_err("sharded_replay_concurrent_8t", "worker panic")
                        })?;
                    }
                    if total != (threads * ops_per_thread) as u64 {
                        return Err(fixture_err(
                            "sharded_replay_concurrent_8t",
                            format!(
                                "expected {} unique records, got {total}",
                                threads * ops_per_thread
                            ),
                        ));
                    }
                    Ok(())
                })
            },
        )?);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. `terrane-cached` `O(1)` S3-FIFO eviction & 16k-key durable leases
// ---------------------------------------------------------------------------

struct EmptyUpstream;

#[async_trait]
impl UpstreamFetcher for EmptyUpstream {
    async fn fetch_blob(
        &self,
        _kind: Kind,
        _id: &Digest,
    ) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(None)
    }
}

/// Runs a real [`HostCacheDaemon`] + [`Sealer`] lease acquire/renew/release
/// round-trip covering `key_count` distinct [`Digest`] keys.
///
/// # Errors
///
/// Returns [`BenchError`] if daemon setup or lease operations fail.
pub async fn run_host_cache_lease_scale(key_count: usize) -> Result<u64, BenchError> {
    let root = tempfile::tempdir()?;
    prepare_cache_directory_layout(root.path())
        .map_err(|e| fixture_err("cached_lease_scale", e))?;
    let sock_dir = tempfile::tempdir()?;
    let sock_path = sock_dir.path().join("seal.sock");
    let listener = UnixListener::bind(&sock_path)?;

    let sealer = Arc::new(
        Sealer::open_for_tests_without_kernel_verity(root.path())
            .map_err(|e| fixture_err("cached_lease_scale", e))?,
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd_srv = Arc::clone(&shutdown);
    let sl_srv = Arc::clone(&sealer);
    let srv = std::thread::spawn(move || serve_listener_until(&listener, None, &sl_srv, &sd_srv));

    let keys: Vec<Digest> = (0..key_count)
        .map(|i| object_id(Kind::Chunk, &(i as u64).to_le_bytes()))
        .collect();
    let client = SealerClient::connect(&sock_path, None)
        .map_err(|e| fixture_err("cached_lease_scale", e))?;
    let clock = Arc::new(ManualHostClock::new(10_000));
    let host_clock: Arc<dyn HostClock> = Arc::clone(&clock) as Arc<dyn HostClock>;
    let daemon = HostCacheDaemon::open(
        HostCacheConfig::new(root.path().to_path_buf(), 64 * 1024 * 1024, 60),
        client,
        Arc::new(EmptyUpstream),
        host_clock,
    )
    .map_err(|e| fixture_err("cached_lease_scale", e))?;

    let (lease_id, _) = daemon
        .acquire_lease(keys, 300)
        .await
        .map_err(|e| fixture_err("cached_lease_scale", e))?;
    let _ = daemon
        .renew_lease(lease_id, Vec::new(), Some(600), false)
        .await
        .map_err(|e| fixture_err("cached_lease_scale", e))?;
    daemon
        .release_lease(lease_id)
        .await
        .map_err(|e| fixture_err("cached_lease_scale", e))?;

    drop(daemon);
    shutdown.store(true, Ordering::Release);
    let _ = srv.join();
    Ok(lease_id)
}

async fn run_host_cache_scale(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    if BenchConfig::matches_str(filter, HOST_SCALE_SUITE, "cached_s3fifo_evict_16k") {
        let count = if quick { 2_048usize } else { 16_384usize };
        let evict_batch = 64usize;
        let iters = if quick { 4 } else { 25 };
        let item_size = 4096u64;

        let mut queues: IndexedQueues<u64> = IndexedQueues::empty(count as u64 * item_size);
        for i in 0..count as u64 {
            queues.insert_in_place(i, item_size);
            if i.is_multiple_of(3) {
                queues.access_in_place(&i);
            }
        }
        let mut next_key = count as u64;

        out.push(measure_sync(
            HOST_SCALE_SUITE,
            "cached_s3fifo_evict_16k",
            1,
            iters,
            (evict_batch as u64) * item_size,
            tracker,
            || {
                let plan = queues.plan_in_place(
                    |_| false,
                    evict_batch * 4,
                    evict_batch as u64 * item_size,
                );
                if !plan.satisfied {
                    return Err(fixture_err(
                        "cached_s3fifo_evict_16k",
                        "S3-FIFO eviction plan was not satisfied",
                    ));
                }
                for _ in 0..plan.victims.len() {
                    let k = next_key;
                    next_key = next_key.wrapping_add(1);
                    queues.insert_in_place(k, item_size);
                    if k.is_multiple_of(3) {
                        queues.access_in_place(&k);
                    }
                }
                black_box(plan.examined);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, HOST_SCALE_SUITE, "cached_lease_16k_keys") {
        let key_count = if quick { 2_048usize } else { 16_384usize };
        let iters = if quick { 2 } else { 5 };
        out.push(
            measure_async(
                HOST_SCALE_SUITE,
                "cached_lease_16k_keys",
                1,
                iters,
                (key_count * 32) as u64,
                tracker,
                || async {
                    let lid = run_host_cache_lease_scale(key_count).await?;
                    black_box(lid);
                    Ok(IoCountersSnapshot::default())
                },
            )
            .await?,
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 4. 50k-entry `terrane-compact` retention/pack-dir & 1,000-manifest `terrane-gc`
// ---------------------------------------------------------------------------

/// Result summary from running the compaction retention + Prolly pack-dir
/// workload at `entry_count` scale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPackDirSummary {
    /// Surviving variants returned by `plan_compaction_retention_indexed`.
    pub surviving_variants: usize,
    /// Evicted variants returned by `plan_compaction_retention_indexed`.
    pub evicted_variants: usize,
    /// Pack-dir entries normalized and inserted into the Prolly tree.
    pub pack_dir_entries: usize,
    /// Number of Prolly pack-dir leaf shards produced.
    pub pack_dir_shards: usize,
    /// Computed Prolly pack-dir Merkle root.
    pub pack_dir_root: Digest,
}

/// Runs `plan_compaction_retention_indexed` + `normalize_pack_dir` +
/// `prolly_pack_dir_shards` + `pack_dir_tree_root` over `entry_count` entries.
///
/// # Errors
///
/// Returns [`BenchError`] if Prolly pack-dir encoding fails.
pub fn run_retention_and_pack_dir_scale(
    entry_count: usize,
) -> Result<RetentionPackDirSummary, BenchError> {
    let now = 1_700_080_000u64;
    let writer_token_id = object_id(Kind::Chunk, b"scale-writer-token");

    let mut variants = Vec::with_capacity(entry_count);
    let mut touches = Vec::with_capacity(entry_count / 4);
    let mut pack_entries = Vec::with_capacity(entry_count);

    for i in 0..entry_count {
        let key = format!("nix/pkg-{i:06}").into_bytes();
        let content_id = object_id(Kind::Chunk, &key);
        let vid = object_id(Kind::Chunk, &(i as u64).to_le_bytes());
        let attested_at = now.saturating_sub((entry_count - i) as u64);
        variants.push(Variant {
            ns: b"nix".to_vec(),
            key: key.clone(),
            variant_id: vid,
            content_id,
            unsigned_payload_hash: content_id,
            writer_token_id,
            metadata: Vec::new(),
            labels: Vec::new(),
            attested_at,
            kind: EntryKind::Live,
            raw_signature: Vec::new(),
        });
        if i % 4 == 0 {
            touches.push(AccessTouch {
                target_ns: b"nix".to_vec(),
                target_key: key,
                target_variant_id: vid,
                last_used: now - 10,
            });
        }
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
        pack_entries.push((
            content_id,
            PackDirEntry {
                location: PackLocation::Main {
                    domain: Domain::Public,
                    pack_id: content_id,
                    nonce: nonce.to_vec(),
                },
                offset: 0,
                len: 1024,
            },
        ));
    }

    // Apply a 75% byte quota on `nix` (1024 bytes/variant) so retention exercises
    // full `O(N log N)` LRU sorting and quota eviction across all 50,000 entries.
    let quota_bytes = ((entry_count * 3) / 4) as u64 * 1024;
    let by_ns = |_ns: &[u8]| NsRetention {
        idle_ttl: None,
        quota_bytes: Some(quota_bytes),
    };
    let ns_rank = |_ns: &[u8]| 0u64;
    let size_of = |_v: &Variant| 1024u64;
    let protected_by_live = |_live: &[Variant], _v: &Variant| false;
    let eviction_priority = |_v: &Variant| 0u64;
    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &size_of,
        protected_by_live: &protected_by_live,
        eviction_priority: &eviction_priority,
    };

    let plan = plan_compaction_retention_indexed(
        &pol,
        |_live| |_v: &Variant| false,
        &RecallSet::empty(),
        &touches,
        now,
        &variants,
    );

    let norm_pd = normalize_pack_dir(&pack_entries);
    let pd_shards = prolly_pack_dir_shards(&norm_pd)
        .map_err(|e| fixture_err("compact_retention_pack_dir", e))?;
    let pd_metas: Vec<_> = pd_shards.iter().map(|(meta, _)| meta.clone()).collect();
    let pd_root =
        pack_dir_tree_root(&pd_metas).map_err(|e| fixture_err("compact_retention_pack_dir", e))?;

    Ok(RetentionPackDirSummary {
        surviving_variants: plan.surviving_variants.len(),
        evicted_variants: plan.evicted_variants.len(),
        pack_dir_entries: norm_pd.len(),
        pack_dir_shards: pd_shards.len(),
        pack_dir_root: pd_root,
    })
}

/// Result summary from running [`Collector::run_cycle`] across a
/// `manifest_count`-manifest store wrapped in [`CountingStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcScaleReport {
    /// Number of manifests scanned by `Collector`.
    pub manifests_scanned: usize,
    /// Number of manifests deleted by `Collector`.
    pub manifests_deleted: usize,
    /// Exact store I/O counts observed during `Collector::run_cycle`.
    pub io: IoCountersSnapshot,
}

/// Builds a `manifest_count`-manifest store sharing one hotcache + Prolly shard
/// set and executes [`Collector::run_cycle`] through [`CountingStore`], proving
/// bounded RAM and shard-fetch deduplication across `manifest_count` manifests.
///
/// # Errors
///
/// Returns [`BenchError`] if store seeding or `Collector::run_cycle` fails.
pub async fn run_multi_manifest_gc_scale(
    manifest_count: usize,
) -> Result<GcScaleReport, BenchError> {
    let base_t = 1_700_090_000u64;
    let timing = CatalogTiming::standard();
    let bucket = MemoryBucket::with_clock(base_t, 0);
    let store_rec = StoreRecord::new([0xF1; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    let _ = bucket
        .create(
            "STORE",
            Bytes::from(store_rec.encode().map_err(|e| fixture_err("gc_scale", e))?),
        )
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;

    let snap_sk = SigningKey::from_bytes(&[0xF2; 32]);
    let writer_token_id = object_id(Kind::Chunk, b"gc-scale-writer");

    // Seed one live chunk pack + shared hotcache with 64 records (multiple shards).
    let mut pb = PackBuilder::new();
    let mut records = Vec::with_capacity(64);
    for i in 0..64usize {
        let data = deterministic_bytes(0xF000 + i as u64, 512);
        let cid = object_id(Kind::Chunk, &data);
        pb.add(PackBody::store_raw(Kind::Chunk, data))
            .map_err(|e| fixture_err("gc_scale", e))?;
        records.push(Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: format!("gc/k-{i:03}").into_bytes(),
                variant_id: object_id(Kind::Chunk, &(i as u64).to_le_bytes()),
            },
            val: EntryValue {
                content_id: cid,
                unsigned_payload_hash: cid,
                writer_token_id,
                metadata: Vec::new(),
                origin_claims: Vec::new(),
                attested_at: base_t,
                kind: EntryKind::Live,
            },
        });
    }
    let pack_bytes = pb.close().map_err(|e| fixture_err("gc_scale", e))?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let scanned = PackScanner::scan(&pack_bytes).map_err(|e| fixture_err("gc_scale", e))?;
    let pidx = index_for(&pack_bytes, &scanned).map_err(|e| fixture_err("gc_scale", e))?;
    let nonce = [0xAA; NONCE_BYTES];
    let pkey = (StoreKey::Pack {
        domain: Domain::Public,
        id: pack_id,
        nonce,
    })
    .render()
    .map_err(|e| fixture_err("gc_scale", e))?;
    let ikey = (StoreKey::Index {
        domain: Domain::Public,
        id: pack_id,
        nonce,
    })
    .render()
    .map_err(|e| fixture_err("gc_scale", e))?;
    let _ = bucket
        .create(&pkey, Bytes::from(pack_bytes))
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;
    let _ = bucket
        .create(
            &ikey,
            Bytes::from(encode_index(&pidx).map_err(|e| fixture_err("gc_scale", e))?),
        )
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;

    let norm_records = normalize_records(&records);
    let (hc, shards) = build_hotcache_with_shards(&norm_records, 65_536)
        .map_err(|e| fixture_err("gc_scale", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("gc_scale", e))?;
    for (nid, s_recs) in &shards {
        let skey = (CatalogKey::HotcacheShard {
            domain: Domain::Public,
            node_id: *nid,
        })
        .render()
        .map_err(|e| fixture_err("gc_scale", e))?;
        let _ = bucket
            .create(
                &skey,
                Bytes::from(encode_shard(s_recs).map_err(|e| fixture_err("gc_scale", e))?),
            )
            .await
            .map_err(|e| fixture_err("gc_scale", e))?;
    }
    let _ = bucket
        .create(
            &(CatalogKey::Hotcache {
                domain: Domain::Public,
                digest: hc_digest,
            })
            .render()
            .map_err(|e| fixture_err("gc_scale", e))?,
            Bytes::from(hc.encode().map_err(|e| fixture_err("gc_scale", e))?),
        )
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;

    let pd_root = pack_dir_tree_root(&[]).map_err(|e| fixture_err("gc_scale", e))?;
    let _ = bucket
        .create(
            &(CatalogKey::PackDir {
                domain: Domain::Public,
                node_id: pd_root,
            })
            .render()
            .map_err(|e| fixture_err("gc_scale", e))?,
            Bytes::from(encode_pack_dir_index(&[]).map_err(|e| fixture_err("gc_scale", e))?),
        )
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;

    // Seed `manifest_count` chained manifests (`seq = 1..=manifest_count`) and
    // their signed companion `Snapshot` objects.
    let mut prev_hash = GENESIS_HASH;
    for seq in 1u64..=(manifest_count as u64) {
        let created = base_t + seq;
        bucket.set_now(created);
        let m = CatalogManifest {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            seq,
            prev_seq: seq - 1,
            prev_manifest_hash: prev_hash,
            tree_root: hc.root,
            pack_dir_root: pd_root,
            watermarks: Vec::new(),
            recall_root: RecallSet::empty().root(),
            hotcache_hash: hc_digest,
            compactor_epoch: 1,
            created_at: created,
        };
        let mkey = (CatalogKey::Manifest {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("gc_scale", e))?;
        let _ = bucket
            .create(
                &mkey,
                Bytes::from(m.encode().map_err(|e| fixture_err("gc_scale", e))?),
            )
            .await
            .map_err(|e| fixture_err("gc_scale", e))?;

        let mut snap = Snapshot::of_manifest(&m, RecallSet::empty(), Vec::new(), Vec::new())
            .map_err(|e| fixture_err("gc_scale", e))?;
        snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
            .map_err(|e| fixture_err("gc_scale", e))?;
        let skey = (CatalogKey::Snapshot {
            domain: Domain::Public,
            epoch: 1,
            seq,
        })
        .render()
        .map_err(|e| fixture_err("gc_scale", e))?;
        let _ = bucket
            .create(
                &skey,
                Bytes::from(snap.encode().map_err(|e| fixture_err("gc_scale", e))?),
            )
            .await
            .map_err(|e| fixture_err("gc_scale", e))?;

        prev_hash = manifest_hash(&m).map_err(|e| fixture_err("gc_scale", e))?;
    }

    // Run `Collector::run_cycle` at `now` past grace for all superseded manifests.
    let run_now = base_t + manifest_count as u64 + timing.grace + 120;
    bucket.set_now(run_now);
    let counting = CountingStore::new(bucket);
    counting.reset_counters();
    let cfg = GcConfig {
        holder: "bench-gc-scale".to_owned(),
        timing,
        lease_term_secs: 600,
        safety_margin_secs: 60,
        dry_run: false,
        snapshot_keys: vec![snap_sk.verifying_key().to_bytes().to_vec()],
        ..GcConfig::default()
    };
    let collector = Collector::new(
        TypedStore::from_parts(counting.clone(), OpenMode::ReadWrite),
        Arc::new(ManualClock::new(run_now, run_now)),
        Arc::new(CounterNonceSource::new([0xF3; 8], 1)),
        cfg,
    );
    let report = collector
        .run_cycle()
        .await
        .map_err(|e| fixture_err("gc_scale", e))?;
    let io = counting.snapshot();

    Ok(GcScaleReport {
        manifests_scanned: report.manifests_scanned,
        manifests_deleted: report.manifests_deleted,
        io,
    })
}

async fn run_scale_compact_gc(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    if BenchConfig::matches_str(filter, SCALE_GC_SUITE, "compact_retention_pack_dir_50k") {
        let entry_count = if quick { 5_000usize } else { 50_000usize };
        let iters = if quick { 2 } else { 5 };
        out.push(measure_sync(
            SCALE_GC_SUITE,
            "compact_retention_pack_dir_50k",
            1,
            iters,
            (entry_count * 64) as u64,
            tracker,
            || {
                let summary = run_retention_and_pack_dir_scale(entry_count)?;
                black_box(summary);
                Ok(())
            },
        )?);
    }

    if BenchConfig::matches_str(filter, SCALE_GC_SUITE, "gc_1000_manifests_cycle") {
        let manifest_count = if quick { 100usize } else { 1_000usize };
        let iters = if quick { 1 } else { 3 };
        out.push(
            measure_async(
                SCALE_GC_SUITE,
                "gc_1000_manifests_cycle",
                0,
                iters,
                (manifest_count * 256) as u64,
                tracker,
                || async {
                    let report = run_multi_manifest_gc_scale(manifest_count).await?;
                    black_box(report.manifests_deleted);
                    Ok(report.io)
                },
            )
            .await?,
        );
    }

    Ok(())
}

/// Executes all extended hot-path and scale benchmark suites (`edge_extended`,
/// `authz_replay`, `host_cache_scale`, `scale_compact_gc`) matching `filter`.
///
/// # Errors
///
/// Returns [`BenchError`] if any fixture or runtime step fails.
pub async fn run_scale_suites(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    run_edge_extended(quick, filter, tracker, out).await?;
    run_authz_replay(quick, filter, tracker, out)?;
    run_host_cache_scale(quick, filter, tracker, out).await?;
    run_scale_compact_gc(quick, filter, tracker, out).await?;
    Ok(())
}
