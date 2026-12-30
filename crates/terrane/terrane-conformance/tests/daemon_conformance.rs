//! Production daemon-level conformance adapters for Terrane.
//!
//! Unlike the pure-model vector suites (`pr3_vectors` .. `pr10_vectors`,
//! `catalog_vectors`), every test in this file replays formal conformance
//! vectors directly through the production daemons and runtimes:
//!
//! 1. [`TerranedService`] (`terraned`) over its real Axum HTTP router
//!    (`gateway` vectors: auth, `Terrane-Selector`, `Cache-Control`,
//!    `hide_existence`, `closureOf`, WAL publish, pack range, snapshot
//!    verification).
//! 2. [`Compactor`] (`terrane-compact`) and [`Collector`] (`terrane-gc`)
//!    against real [`FsStore`] and [`MemoryBucket`] backends (`collect`,
//!    compaction, manifest-tail ordering, `pruneRecall`, CBOR-valid bad-sig
//!    WAL quarantine, and `<domain>/PROBE/<nonce>` sweep).
//! 3. [`EdgeRuntime`] (`terrane-edge`) over an in-memory [`EdgeBucketReader`]
//!    (`edge` vectors: `/v1/store`, auth, `421` unserved routes, `307` SigV4
//!    redirects, `/presign`, Hotcache hit/miss, `Terrane-Selector`, and
//!    snapshot verification).
//! 4. [`HostCacheDaemon`] & [`IndexedQueues`] (`terrane-cached` +
//!    `terrane-seal`) replaying all `evict` vectors and live host-cache
//!    lease, grace, quota, and recovery scenarios.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, StatusCode, header};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Envelope, Grant, PROOF_HEADER, Pattern, Proof,
    SELECTOR_HEADER, Token, Verb, WRITER_ID_CLAIM_KEY, encode_authorization_header,
    encode_selector_header_bytes, issue_token_ed25519, sign_proof_ed25519,
};
use terrane_cached::{
    CacheDaemonError, HostCacheConfig, HostCacheDaemon, HostClock, IndexedQueues, ManualHostClock,
    SealerClient, UpstreamFetcher, prepare_cache_directory_layout,
};
use terrane_catalog::hotcache::{build_hotcache_with_shards, hotcache_digest};
use terrane_catalog::multimap::{
    EntryValue, Manifest as CatalogManifest, Record, RecordKey, encode_shard, normalize_records,
};
use terrane_catalog::pack_dir::{encode_pack_dir_index, pack_dir_tree_root};
use terrane_catalog::provenance::{Selector as CatalogSelector, Tier as CatalogTier};
use terrane_catalog::recall::{
    FreshnessMode, RecallEntry, RecallSet, RecallTarget, Snapshot, Timestamp,
};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment, merkle_root, segment_hash,
    segment_preimage,
};
use terrane_compact::{Compactor, CompactorConfig, CompactorKeys};
use terrane_conformance::{assert_json_eq, discover_vectors, vectors_root};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::{format_digest, object_id};
use terrane_edge::sigv4::SigV4Config;
use terrane_edge::{EdgeBucketReader, EdgeError, EdgeHttpRequest, EdgeRuntime, EdgeRuntimeConfig};
use terrane_format::commit::{Ed25519StrictScheme, StoredCommit, encode_commit, sign_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, NONCE_BYTES, StoreKey};
use terrane_format::node::{StoredEntry, StoredNode, encode_node};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_gc::{CatalogTiming, Collector, GcConfig};
use terrane_pack::{PackBody, PackBuilder, PackScanner, encode_index, index_for};
use terrane_seal::{Sealer, serve_listener_until};
use terrane_store::{
    CounterNonceSource, FsStore, ManualClock, MemoryBucket, ObjectStore, OpenMode, TypedStore,
};
use terrane_wire::body::{
    PresignRange, decode_catalog_row, decode_presign_response, encode_has_request,
    encode_presign_request, encode_selector,
};
use terrane_wire::route::{Method as WireMethod, Route, cut_target};
use terraned::{DynStore, TerranedConfig, TerranedService, build_router};
use tower::ServiceExt as _;

// ---------------------------------------------------------------------------
// Shared Ed25519 fixture helpers
// ---------------------------------------------------------------------------

fn issue_test_token(
    issuer: &SigningKey,
    holder: &SigningKey,
    subject: &[u8],
    writer_id: Option<&[u8]>,
    grants: Vec<Grant>,
    expiry: u64,
) -> Token {
    let mut claims = vec![(b"origin.ci".to_vec(), b"conformance".to_vec())];
    if let Some(wid) = writer_id {
        claims.push((WRITER_ID_CLAIM_KEY.to_vec(), wid.to_vec()));
    }
    let root = terrane_authz::RootBlock {
        subject: subject.to_vec(),
        grants,
        claims,
        holder: holder.verifying_key().to_bytes().to_vec(),
        expiry,
    };
    match issue_token_ed25519(issuer, root) {
        Ok(tok) => tok,
        Err(err) => panic!("issue_token_ed25519 failed: {err}"),
    }
}

fn grant(domain: Domain, pat: &str, verbs: Vec<Verb>) -> Grant {
    let Some(pattern) = Pattern::parse_utf8(pat) else {
        panic!("invalid test pattern `{pat}`");
    };
    Grant {
        domain,
        pattern,
        verbs,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_signed_http_req(
    method: HttpMethod,
    uri: &str,
    body: Vec<u8>,
    token: &Token,
    holder: &SigningKey,
    now: u64,
    nonce: [u8; 16],
    selector_hdr: Option<&str>,
    selector_cbor_for_sig: &[u8],
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    let auth_bytes = match encode_authorization_header(token) {
        Ok(b) => b,
        Err(err) => panic!("encode_authorization_header failed: {err}"),
    };
    let wire_method = match method {
        HttpMethod::GET => WireMethod::Get,
        HttpMethod::PUT => WireMethod::Put,
        HttpMethod::POST => WireMethod::Post,
        _ => panic!("unsupported method {method}"),
    };
    let (raw_path, raw_query) = cut_target(uri.as_bytes());
    let Some(route) = Route::parse(wire_method, raw_path, raw_query) else {
        panic!("invalid route for {method} {uri}");
    };
    let Some(authz_req) = route.required() else {
        panic!("route requires no auth: {uri}");
    };
    let stub = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let env = Envelope::of_with_selector(
        method.as_str().as_bytes(),
        uri.as_bytes(),
        &body,
        &stub,
        selector_cbor_for_sig,
    );
    let proof = match sign_proof_ed25519(token, holder, &authz_req, &env) {
        Ok(p) => p,
        Err(err) => panic!("sign_proof_ed25519 failed: {err}"),
    };
    let proof_hdr = match proof.encode_header() {
        Ok(h) => h,
        Err(err) => panic!("encode proof header failed: {err}"),
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(sel) = selector_hdr {
        builder = builder.header(SELECTOR_HEADER, sel);
    }
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    match builder.body(Body::from(body)) {
        Ok(req) => req,
        Err(err) => panic!("request build failed: {err}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_signed_wal_seg(
    catalog_id: &[u8],
    domain: &Domain,
    writer: &[u8],
    seq: u64,
    prev_wal_hash: Digest,
    base_l1_epoch: u64,
    token: &Token,
    holder: &SigningKey,
    entries: Vec<WalEntry>,
) -> (WalSegment, Digest) {
    let mroot = match merkle_root(&entries) {
        Ok(r) => r,
        Err(err) => panic!("merkle_root failed: {err}"),
    };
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
    let pre = match segment_preimage(&seg.header) {
        Ok(p) => p,
        Err(err) => panic!("segment_preimage failed: {err}"),
    };
    seg.header.signature = holder.sign(&pre).to_bytes().to_vec();
    let hash = match segment_hash(&seg) {
        Ok(h) => h,
        Err(err) => panic!("segment_hash failed: {err}"),
    };
    (seg, hash)
}

fn sign_ts(ts_sk: &SigningKey, ts: &mut Timestamp) {
    ts.signer = ts_sk.verifying_key().to_bytes().to_vec();
    let pre = match ts.preimage() {
        Ok(p) => p,
        Err(err) => panic!("timestamp preimage failed: {err}"),
    };
    ts.signature = ts_sk.sign(&pre).to_bytes().to_vec();
}

#[allow(clippy::too_many_arguments)]
async fn seed_l1_catalog(
    store: &dyn ObjectStore,
    catalog_id: &[u8],
    domain: &Domain,
    seq: u64,
    records: &[Record],
    snap_sk: &SigningKey,
    ts_sk: &SigningKey,
    now: u64,
    tamper_snap_sig: bool,
) -> (CatalogManifest, Snapshot, Timestamp) {
    let norm = normalize_records(records);
    let (hc, shards) = match build_hotcache_with_shards(&norm, 16_384) {
        Ok(v) => v,
        Err(err) => panic!("build_hotcache_with_shards failed: {err}"),
    };
    let hc_bytes = match hc.encode() {
        Ok(b) => b,
        Err(err) => panic!("hc encode failed: {err}"),
    };
    let hc_digest = match hotcache_digest(&hc) {
        Ok(d) => d,
        Err(err) => panic!("hc digest failed: {err}"),
    };
    for (nid, s_recs) in &shards {
        let skey = CatalogKey::HotcacheShard {
            domain: domain.clone(),
            node_id: *nid,
        }
        .render()
        .unwrap_or_else(|e| panic!("render shard key: {e}"));
        let sbytes = encode_shard(s_recs).unwrap_or_else(|e| panic!("encode shard: {e}"));
        let _ = store.create(&skey, Bytes::from(sbytes)).await;
    }
    let hkey = CatalogKey::Hotcache {
        domain: domain.clone(),
        digest: hc_digest,
    }
    .render()
    .unwrap_or_else(|e| panic!("render hc key: {e}"));
    let _ = store.create(&hkey, Bytes::from(hc_bytes)).await;

    let pd_root = pack_dir_tree_root(&[]).unwrap_or_else(|e| panic!("pd root: {e}"));
    let pd_key = CatalogKey::PackDir {
        domain: domain.clone(),
        node_id: pd_root,
    }
    .render()
    .unwrap_or_else(|e| panic!("render pd key: {e}"));
    let pd_bytes = encode_pack_dir_index(&[]).unwrap_or_else(|e| panic!("encode pd: {e}"));
    let _ = store.create(&pd_key, Bytes::from(pd_bytes)).await;

    let manifest = CatalogManifest {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        seq,
        prev_seq: seq.saturating_sub(1),
        prev_manifest_hash: GENESIS_HASH,
        tree_root: hc.root,
        pack_dir_root: pd_root,
        watermarks: Vec::new(),
        recall_root: RecallSet::empty().root(),
        hotcache_hash: hc_digest,
        compactor_epoch: 1,
        created_at: now,
    };
    let mkey = CatalogKey::Manifest {
        domain: domain.clone(),
        epoch: 1,
        seq,
    }
    .render()
    .unwrap_or_else(|e| panic!("render manifest key: {e}"));
    let mbytes = manifest
        .encode()
        .unwrap_or_else(|e| panic!("encode manifest: {e}"));
    let _ = store.create(&mkey, Bytes::from(mbytes.clone())).await;

    let latest_key = CatalogKey::ManifestLatest {
        domain: domain.clone(),
    }
    .render()
    .unwrap_or_else(|e| panic!("render latest key: {e}"));
    let _ = store.create(&latest_key, Bytes::from(mbytes)).await;

    let mut snap = Snapshot::of_manifest(&manifest, RecallSet::empty(), Vec::new(), Vec::new())
        .unwrap_or_else(|e| panic!("snapshot: {e}"));
    snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
        .unwrap_or_else(|e| panic!("sign snapshot: {e}"));
    if tamper_snap_sig {
        snap.signature[0] ^= 0xFF;
    }
    let snap_digest = snap.digest().unwrap_or_else(|e| panic!("snap digest: {e}"));
    let skey = CatalogKey::Snapshot {
        domain: domain.clone(),
        epoch: 1,
        seq,
    }
    .render()
    .unwrap_or_else(|e| panic!("render snap key: {e}"));
    let sbytes = snap.encode().unwrap_or_else(|e| panic!("encode snap: {e}"));
    let _ = store.create(&skey, Bytes::from(sbytes)).await;

    let mut ts = Timestamp {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        snapshot_seq: seq,
        snapshot_hash: snap_digest,
        issued_at: now,
        expires_at: now + 3600,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    sign_ts(ts_sk, &mut ts);
    let tkey = CatalogKey::Timestamp {
        domain: domain.clone(),
    }
    .render()
    .unwrap_or_else(|e| panic!("render ts key: {e}"));
    let tbytes = ts.encode().unwrap_or_else(|e| panic!("encode ts: {e}"));
    let _ = store.create(&tkey, Bytes::from(tbytes)).await;

    (manifest, snap, ts)
}

// ===========================================================================
// 1. `TerranedService` (`terraned`) Daemon-Level Conformance Adapter
// ===========================================================================

#[tokio::test]
async fn terraned_service_replays_gateway_conformance_vectors() {
    // Load the checked-in `gateway` formal vectors so expected HTTP statuses are
    // anchored directly to `formal/terrane/vectors/gateway/*.expected.json`.
    let gw_vectors = discover_vectors(&vectors_root(), "gateway")
        .unwrap_or_else(|e| panic!("discover gateway vectors: {e}"));
    let expected_status = |name: &str| -> u16 {
        let Some(pair) = gw_vectors.iter().find(|p| p.name == name) else {
            panic!("missing formal gateway vector `{name}`");
        };
        pair.expected
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or_else(|| panic!("gateway vector `{name}` missing integer status"))
    };

    let now = 1_700_010_000u64;
    let bucket = MemoryBucket::with_clock(now, 0);
    let store_rec = StoreRecord::new([0xA7; 16]);
    let store_bytes = store_rec.encode().unwrap_or_else(|e| panic!("store: {e}"));
    let catalog_id = store_rec.catalog_id().to_vec();
    let _ = bucket
        .create("STORE", Bytes::from(store_bytes.clone()))
        .await;

    let issuer = SigningKey::from_bytes(&[0x11; 32]);
    let pub_holder = SigningKey::from_bytes(&[0x22; 32]);
    let revoked_holder = SigningKey::from_bytes(&[0x23; 32]);
    let snap_sk = SigningKey::from_bytes(&[0x33; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x44; 32]);
    let commit_sk = SigningKey::from_bytes(&[0x55; 32]);

    let pub_token = issue_test_token(
        &issuer,
        &pub_holder,
        b"pub-client",
        Some(b"writer-1"),
        vec![
            grant(Domain::Public, "**", vec![Verb::Read, Verb::Commit]),
            grant(Domain::Public, "wal/writer-1", vec![Verb::Commit]),
        ],
        now + 3600,
    );
    let revoked_token = issue_test_token(
        &issuer,
        &revoked_holder,
        b"revoked-client",
        Some(b"writer-rev"),
        vec![grant(Domain::Public, "**", vec![Verb::Read, Verb::Commit])],
        now + 3600,
    );
    let revoked_tok_id = revoked_token
        .id_blake3()
        .unwrap_or_else(|e| panic!("revoked tok id: {e}"));

    // Seed an active domain recall for `revoked_token`.
    let revoke_entry = RecallEntry {
        target: RecallTarget::TokenId {
            id: revoked_tok_id,
            token_expiry: revoked_token.root.expiry,
        },
        reason: b"revoked-in-conformance".to_vec(),
        recalled_at: now - 10,
    };
    let rev_bytes = revoke_entry.encode().unwrap_or_else(|e| panic!("rev: {e}"));
    let rev_id = Digest::new(*blake3::hash(&rev_bytes).as_bytes());
    let rev_key = CatalogKey::Recall {
        domain: Domain::Public,
        id: rev_id,
    }
    .render()
    .unwrap_or_else(|e| panic!("rev key: {e}"));
    let _ = bucket.create(&rev_key, Bytes::from(rev_bytes)).await;

    // Seed a real pack in `public` containing a valid commit+tree+chunk closure,
    // plus a secret pack in `private:secret` (unreadable by `pub_token`).
    let chunk_data = b"conformance-closure-payload".to_vec();
    let chunk_body = PackBody::store_raw(Kind::Chunk, chunk_data.clone());
    let chunk_id = chunk_body.id;

    let leaf = StoredNode::Leaf(vec![(
        b"hello.txt".to_vec(),
        StoredEntry::File {
            executable: false,
            size: chunk_data.len() as u64,
            content: ContentRef::Inline(chunk_id),
        },
    )]);
    let node_body = PackBody::store_raw(
        Kind::Node,
        encode_node(&leaf).unwrap_or_else(|e| panic!("node: {e}")),
    );
    let node_id = node_body.id;

    let unsigned_commit = StoredCommit {
        tree: node_id,
        parents: Vec::new(),
        author: "conformance".to_owned(),
        time: now,
        message: "closure root".to_owned(),
        token: pub_token.id_blake3().unwrap_or(Digest::ZERO),
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let signed_commit = sign_commit(
        &Ed25519StrictScheme,
        &commit_sk.to_bytes(),
        &unsigned_commit,
    )
    .unwrap_or_else(|e| panic!("sign commit: {e}"));
    let commit_body = PackBody::store_raw(
        Kind::Commit,
        encode_commit(&signed_commit).unwrap_or_else(|e| panic!("commit: {e}")),
    );
    let valid_commit_id = commit_body.id;

    // Store data (`Chunk`) and metadata (`Node` + `Commit`) in separate packs
    // (Terrane forbids mixing data and metadata objects inside one pack).
    let mut pub_data_builder = PackBuilder::new();
    pub_data_builder
        .add(chunk_body)
        .unwrap_or_else(|e| panic!("add chunk: {e}"));
    let pub_data_pack_bytes = pub_data_builder
        .close()
        .unwrap_or_else(|e| panic!("close data: {e}"));
    let pub_data_pack_id = object_id(Kind::Pack, &pub_data_pack_bytes);
    let pub_data_scanned =
        PackScanner::scan(&pub_data_pack_bytes).unwrap_or_else(|e| panic!("scan data: {e}"));
    let pub_data_idx = index_for(&pub_data_pack_bytes, &pub_data_scanned)
        .unwrap_or_else(|e| panic!("index_for data: {e}"));
    let pub_data_idx_bytes =
        encode_index(&pub_data_idx).unwrap_or_else(|e| panic!("enc data idx: {e}"));
    let pub_data_nonce = [0x10; NONCE_BYTES];
    let _ = bucket
        .create(
            &StoreKey::Pack {
                domain: Domain::Public,
                id: pub_data_pack_id,
                nonce: pub_data_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("dpk: {e}")),
            Bytes::from(pub_data_pack_bytes),
        )
        .await;
    let _ = bucket
        .create(
            &StoreKey::Index {
                domain: Domain::Public,
                id: pub_data_pack_id,
                nonce: pub_data_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("dik: {e}")),
            Bytes::from(pub_data_idx_bytes),
        )
        .await;

    let mut pub_builder = PackBuilder::new();
    for b in [node_body, commit_body] {
        pub_builder.add(b).unwrap_or_else(|e| panic!("add: {e}"));
    }
    let pub_pack_bytes = pub_builder.close().unwrap_or_else(|e| panic!("close: {e}"));
    let pub_pack_id = object_id(Kind::Pack, &pub_pack_bytes);
    let pub_scanned = PackScanner::scan(&pub_pack_bytes).unwrap_or_else(|e| panic!("scan: {e}"));
    let pub_idx =
        index_for(&pub_pack_bytes, &pub_scanned).unwrap_or_else(|e| panic!("index_for: {e}"));
    let pub_idx_bytes = encode_index(&pub_idx).unwrap_or_else(|e| panic!("enc idx: {e}"));
    let pub_nonce = [0x11; NONCE_BYTES];
    let _ = bucket
        .create(
            &StoreKey::Pack {
                domain: Domain::Public,
                id: pub_pack_id,
                nonce: pub_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("pk: {e}")),
            Bytes::from(pub_pack_bytes.clone()),
        )
        .await;
    let _ = bucket
        .create(
            &StoreKey::Index {
                domain: Domain::Public,
                id: pub_pack_id,
                nonce: pub_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("ik: {e}")),
            Bytes::from(pub_idx_bytes),
        )
        .await;

    let secret_chunk = PackBody::store_raw(Kind::Chunk, b"private-secret-only".to_vec());
    let secret_chunk_id = secret_chunk.id;
    let mut priv_builder = PackBuilder::new();
    priv_builder
        .add(secret_chunk)
        .unwrap_or_else(|e| panic!("priv add: {e}"));
    let priv_pack_bytes = priv_builder
        .close()
        .unwrap_or_else(|e| panic!("priv close: {e}"));
    let priv_pack_id = object_id(Kind::Pack, &priv_pack_bytes);
    let priv_scanned =
        PackScanner::scan(&priv_pack_bytes).unwrap_or_else(|e| panic!("priv scan: {e}"));
    let priv_idx =
        index_for(&priv_pack_bytes, &priv_scanned).unwrap_or_else(|e| panic!("priv idx: {e}"));
    let priv_nonce = [0x22; NONCE_BYTES];
    let priv_domain = Domain::Private(b"secret".to_vec());
    let _ = bucket
        .create(
            &StoreKey::Pack {
                domain: priv_domain.clone(),
                id: priv_pack_id,
                nonce: priv_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("ppk: {e}")),
            Bytes::from(priv_pack_bytes),
        )
        .await;
    let _ = bucket
        .create(
            &StoreKey::Index {
                domain: priv_domain.clone(),
                id: priv_pack_id,
                nonce: priv_nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("pik: {e}")),
            Bytes::from(encode_index(&priv_idx).unwrap_or_else(|e| panic!("pidx: {e}"))),
        )
        .await;

    // Seed L1 catalog in `public` with 1 live record `pkg-a`.
    let pub_rec = Record {
        rkey: RecordKey {
            ns: b"nix".to_vec(),
            key: b"pkg-a".to_vec(),
            variant_id: object_id(Kind::Chunk, b"var-a"),
        },
        val: EntryValue {
            content_id: chunk_id,
            unsigned_payload_hash: chunk_id,
            writer_token_id: pub_token.id_blake3().unwrap_or(Digest::ZERO),
            metadata: b"nar-a".to_vec(),
            origin_claims: vec![(b"origin.ci".to_vec(), b"conformance".to_vec())],
            attested_at: now - 5,
            kind: EntryKind::Live,
        },
    };
    let _ = seed_l1_catalog(
        &bucket,
        &catalog_id,
        &Domain::Public,
        1,
        &[pub_rec],
        &snap_sk,
        &ts_sk,
        now,
        false,
    )
    .await;

    // Build production `TerranedService` + Axum router.
    let mut cfg = TerranedConfig::new(
        store_bytes.clone(),
        vec![issuer.verifying_key().to_bytes().to_vec()],
    );
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
    let store = TypedStore::from_parts(DynStore(Arc::new(bucket.clone())), OpenMode::ReadWrite);
    let service = TerranedService::open(
        cfg.clone(),
        store,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0u8; 8], 1)),
    )
    .await
    .unwrap_or_else(|e| panic!("TerranedService::open failed: {e}"));
    let app = build_router(service);

    // (a) `GET /v1/store` unauthenticated + malformed Terrane-Selector ignored on non-catalog route.
    let store_req = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/store")
        .header(SELECTOR_HEADER, "!!!not-base64url!!!")
        .body(Body::empty())
        .unwrap_or_else(|e| panic!("store req: {e}"));
    let resp = app
        .clone()
        .oneshot(store_req)
        .await
        .unwrap_or_else(|e| panic!("store oneshot: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(body.as_ref(), store_bytes.as_slice());

    // (b) `no-token` -> matches formal vector status (404, hide_existence).
    let unauth_req = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/public/catalog/nix/pkg-a")
        .body(Body::empty())
        .unwrap_or_else(|e| panic!("unauth req: {e}"));
    let resp = app
        .clone()
        .oneshot(unauth_req)
        .await
        .unwrap_or_else(|e| panic!("unauth oneshot: {e}"));
    assert_eq!(resp.status().as_u16(), expected_status("no-token"));

    // (c) `revoked-caller-token-refused` -> 404.
    let rev_req = make_signed_http_req(
        HttpMethod::GET,
        "/v1/public/catalog/nix/pkg-a",
        Vec::new(),
        &revoked_token,
        &revoked_holder,
        now,
        [1u8; 16],
        None,
        &[],
        &[],
    );
    let resp = app
        .clone()
        .oneshot(rev_req)
        .await
        .unwrap_or_else(|e| panic!("revoked oneshot: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("revoked-caller-token-refused")
    );

    // (d) Valid public `catalogGet` returns 200 (mutable -> no immutable Cache-Control),
    //     public immutable `packGet` returns `Cache-Control: public, max-age=31536000, immutable`,
    //     AND replay of the exact same signed proof returns `replayed` status (404).
    let get_req_1 = make_signed_http_req(
        HttpMethod::GET,
        "/v1/public/catalog/nix/pkg-a",
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [2u8; 16],
        None,
        &[],
        &[],
    );
    let resp = app
        .clone()
        .oneshot(get_req_1)
        .await
        .unwrap_or_else(|e| panic!("catalogGet: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        None,
        "mutable public catalog GET must not advertise immutable caching"
    );

    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pub_pack_id));
    let pack_req = make_signed_http_req(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [12u8; 16],
        None,
        &[],
        &[],
    );
    let pack_resp = app
        .clone()
        .oneshot(pack_req)
        .await
        .unwrap_or_else(|e| panic!("packGet: {e}"));
    assert_eq!(pack_resp.status(), StatusCode::OK);
    assert_eq!(
        pack_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        None,
        "public gateway routes follow `Terrane.Wire.Edge.cache_control_header` (`None`)"
    );
    let get_req_replay = make_signed_http_req(
        HttpMethod::GET,
        "/v1/public/catalog/nix/pkg-a",
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [2u8; 16],
        None,
        &[],
        &[],
    );
    let resp = app
        .clone()
        .oneshot(get_req_replay)
        .await
        .unwrap_or_else(|e| panic!("replay: {e}"));
    assert_eq!(resp.status().as_u16(), expected_status("replayed"));

    // (e) Malformed `Terrane-Selector` returns 400 on BOTH present AND absent catalog keys
    //     (zero 404 existence oracle), while ignored on authenticated non-catalog `/has`.
    let bad_cbor = [0xFFu8, 0x00, 0xAA];
    let bad_sel_hdr = String::from_utf8(encode_selector_header_bytes(&bad_cbor))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    for (uri, vec_name, nonce_byte) in [
        (
            "/v1/public/catalog/nix/pkg-a",
            "malformed-selector-present-key-rejected",
            3u8,
        ),
        (
            "/v1/public/catalog/nix/absent-key",
            "malformed-selector-absent-key-rejected",
            4u8,
        ),
    ] {
        let req = make_signed_http_req(
            HttpMethod::GET,
            uri,
            Vec::new(),
            &pub_token,
            &pub_holder,
            now,
            [nonce_byte; 16],
            Some(&bad_sel_hdr),
            &bad_cbor,
            &[],
        );
        let resp = app
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|e| panic!("malformed selector: {e}"));
        assert_eq!(resp.status().as_u16(), expected_status(vec_name));
    }

    // (f) `has-hides-other-domain` + `malformed-selector-non-catalog-ignored`:
    //     `public` token sees `chunk_id` (true) and does NOT see `secret_chunk_id` (false),
    //     and malformed `Terrane-Selector` on non-catalog `/has` is ignored (200 OK).
    let has_body = encode_has_request(&[chunk_id, secret_chunk_id])
        .unwrap_or_else(|e| panic!("encode has: {e}"));
    let has_req = make_signed_http_req(
        HttpMethod::POST,
        "/v1/public/has",
        has_body,
        &pub_token,
        &pub_holder,
        now,
        [5u8; 16],
        Some("!!!not-base64url!!!"),
        &[],
        &[],
    );
    let resp = app
        .clone()
        .oneshot(has_req)
        .await
        .unwrap_or_else(|e| panic!("has: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("malformed-selector-non-catalog-ignored")
    );
    let has_resp_bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("has body: {e}"))
        .to_bytes();
    let bitmap = terrane_wire::body::decode_has_response(2, &has_resp_bytes)
        .unwrap_or_else(|e| panic!("decode has: {e}"));
    assert_eq!(bitmap, vec![true, false]);

    // (g) `hide_existence` on unreadable private domain -> 404.
    let priv_get = make_signed_http_req(
        HttpMethod::GET,
        "/v1/private/secret/catalog/nix/pkg-a",
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [6u8; 16],
        None,
        &[],
        &[],
    );
    let resp = app
        .clone()
        .oneshot(priv_get)
        .await
        .unwrap_or_else(|e| panic!("priv get: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("catalog-get-unreadable-absent")
    );

    // (h) Immutable `packGet` Range returns 206 + `immutable` Cache-Control; OOB range returns 400.
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pub_pack_id));
    let range_req = make_signed_http_req(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [7u8; 16],
        None,
        &[],
        &[("range", "bytes=0-15")],
    );
    let resp = app
        .clone()
        .oneshot(range_req)
        .await
        .unwrap_or_else(|e| panic!("range get: {e}"));
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        None,
        "public pack range GET follows `cache_control_header` (`None`)"
    );
    let range_body = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("range body: {e}"))
        .to_bytes();
    assert_eq!(range_body.as_ref(), &pub_pack_bytes[..16]);

    let oob_req = make_signed_http_req(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [8u8; 16],
        None,
        &[],
        &[("range", "bytes=999999-1000000")],
    );
    let resp = app
        .clone()
        .oneshot(oob_req)
        .await
        .unwrap_or_else(|e| panic!("oob range: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("pack-get-range-oob-rejected")
    );

    // (i) `closureOf` on `walAppend` (`ns = "refs"`): missing target commit rejected 400,
    //     complete closure (`valid_commit_id`) accepted 201, duplicate seq rejected 412.
    let missing_commit_id = object_id(Kind::Commit, b"does-not-exist-anywhere");
    let (bad_clos_seg, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"writer-1",
        1,
        GENESIS_HASH,
        1,
        &pub_token,
        &pub_holder,
        vec![WalEntry {
            ns: b"refs".to_vec(),
            key: b"heads/missing".to_vec(),
            content_id: missing_commit_id,
            metadata: Vec::new(),
            attested_at: now,
            kind: EntryKind::Live,
        }],
    );
    let bad_clos_req = make_signed_http_req(
        HttpMethod::POST,
        "/v1/public/wal/writer-1",
        bad_clos_seg.encode().unwrap_or_else(|e| panic!("enc: {e}")),
        &pub_token,
        &pub_holder,
        now,
        [9u8; 16],
        None,
        &[],
        &[("if-none-match", "*")],
    );
    let resp = app
        .clone()
        .oneshot(bad_clos_req)
        .await
        .unwrap_or_else(|e| panic!("bad closure wal: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("wal-append-closure-missing-rejected")
    );

    let (ok_clos_seg, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"writer-1",
        1,
        GENESIS_HASH,
        1,
        &pub_token,
        &pub_holder,
        vec![WalEntry {
            ns: b"refs".to_vec(),
            key: b"heads/main".to_vec(),
            content_id: valid_commit_id,
            metadata: Vec::new(),
            attested_at: now,
            kind: EntryKind::Live,
        }],
    );
    let ok_clos_bytes = ok_clos_seg.encode().unwrap_or_else(|e| panic!("enc: {e}"));
    let ok_clos_req = make_signed_http_req(
        HttpMethod::POST,
        "/v1/public/wal/writer-1",
        ok_clos_bytes.clone(),
        &pub_token,
        &pub_holder,
        now,
        [10u8; 16],
        None,
        &[],
        &[("if-none-match", "*")],
    );
    let resp = app
        .clone()
        .oneshot(ok_clos_req)
        .await
        .unwrap_or_else(|e| panic!("ok closure wal: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("wal-append-closure-ok")
    );

    let dup_wal_req = make_signed_http_req(
        HttpMethod::POST,
        "/v1/public/wal/writer-1",
        ok_clos_bytes,
        &pub_token,
        &pub_holder,
        now,
        [11u8; 16],
        None,
        &[],
        &[("if-none-match", "*")],
    );
    let resp = app
        .clone()
        .oneshot(dup_wal_req)
        .await
        .unwrap_or_else(|e| panic!("dup wal: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("wal-append-compacted-conflict")
    );

    // (j) Snapshot verification: tampered snapshot signature rejected fail-closed (404).
    let bad_snap_bucket = MemoryBucket::with_clock(now, 0);
    let _ = bad_snap_bucket
        .create("STORE", Bytes::from(store_bytes.clone()))
        .await;
    let rec_bad = Record {
        rkey: RecordKey {
            ns: b"nix".to_vec(),
            key: b"pkg-a".to_vec(),
            variant_id: object_id(Kind::Chunk, b"var-a"),
        },
        val: EntryValue {
            content_id: chunk_id,
            unsigned_payload_hash: chunk_id,
            writer_token_id: pub_token.id_blake3().unwrap_or(Digest::ZERO),
            metadata: b"nar-a".to_vec(),
            origin_claims: Vec::new(),
            attested_at: now - 5,
            kind: EntryKind::Live,
        },
    };
    let _ = seed_l1_catalog(
        &bad_snap_bucket,
        &catalog_id,
        &Domain::Public,
        2,
        &[rec_bad],
        &snap_sk,
        &ts_sk,
        now,
        true,
    )
    .await;
    let bad_store =
        TypedStore::from_parts(DynStore(Arc::new(bad_snap_bucket)), OpenMode::ReadWrite);
    let bad_svc = TerranedService::open(
        cfg,
        bad_store,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0u8; 8], 50)),
    )
    .await
    .unwrap_or_else(|e| panic!("bad snap service: {e}"));
    let bad_app = build_router(bad_svc);
    let bad_snap_req = make_signed_http_req(
        HttpMethod::GET,
        "/v1/public/catalog/nix/pkg-a",
        Vec::new(),
        &pub_token,
        &pub_holder,
        now,
        [12u8; 16],
        None,
        &[],
        &[],
    );
    let resp = bad_app
        .oneshot(bad_snap_req)
        .await
        .unwrap_or_else(|e| panic!("bad snap oneshot: {e}"));
    assert_eq!(
        resp.status().as_u16(),
        expected_status("bad-sig-snapshot-rejected")
    );
}

// ===========================================================================
// 2. `Compactor` (`terrane-compact`) & `Collector` (`terrane-gc`) Conformance
// ===========================================================================

#[tokio::test]
async fn compactor_and_collector_replay_collect_and_catalog_conformance_vectors() {
    let timing = CatalogTiming {
        writer_ttl: 100,
        reader_ttl: 100,
        list_lag: 50,
        grace: 300,
        variant_ttl: 500,
    };
    let start_t = 1_700_020_000u64;
    let bucket = MemoryBucket::with_clock(start_t, 0);
    let store_rec = StoreRecord::new([0xB9; 16]);
    let catalog_id = store_rec.catalog_id().to_vec();
    let _ = bucket
        .create(
            "STORE",
            Bytes::from(store_rec.encode().unwrap_or_else(|e| panic!("store: {e}"))),
        )
        .await;

    let issuer = SigningKey::from_bytes(&[0x31; 32]);
    let good_holder = SigningKey::from_bytes(&[0x32; 32]);
    let rev_holder = SigningKey::from_bytes(&[0x33; 32]);
    let bad_holder = SigningKey::from_bytes(&[0x34; 32]);
    let snap_seed = [0x35; 32];
    let ts_seed = [0x36; 32];

    let good_tok = issue_test_token(
        &issuer,
        &good_holder,
        b"good-w",
        Some(b"good-w"),
        vec![grant(Domain::Public, "**", vec![Verb::Read, Verb::Commit])],
        start_t + 10_000,
    );
    let rev_tok = issue_test_token(
        &issuer,
        &rev_holder,
        b"rev-w",
        Some(b"rev-w"),
        vec![grant(Domain::Public, "**", vec![Verb::Read, Verb::Commit])],
        start_t + 200,
    );
    let rev_tok_id = rev_tok
        .id_blake3()
        .unwrap_or_else(|e| panic!("rev id: {e}"));
    let bad_tok = issue_test_token(
        &issuer,
        &bad_holder,
        b"bad-w",
        Some(b"bad-w"),
        vec![grant(Domain::Public, "**", vec![Verb::Read, Verb::Commit])],
        start_t + 10_000,
    );

    // 1. Seed good-w seq=1, rev-w seq=1, and a CBOR-valid bad-signature WAL for bad-w seq=1.
    let (good_seg1, good_h1) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"good-w",
        1,
        GENESIS_HASH,
        0,
        &good_tok,
        &good_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"good-pkg-1".to_vec(),
            content_id: object_id(Kind::Chunk, b"good-1"),
            metadata: b"m1".to_vec(),
            attested_at: start_t,
            kind: EntryKind::Live,
        }],
    );
    let (rev_seg1, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"rev-w",
        1,
        GENESIS_HASH,
        0,
        &rev_tok,
        &rev_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"rev-pkg-1".to_vec(),
            content_id: object_id(Kind::Chunk, b"rev-1"),
            metadata: b"rm1".to_vec(),
            attested_at: start_t,
            kind: EntryKind::Live,
        }],
    );
    let (mut bad_seg1, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"bad-w",
        1,
        GENESIS_HASH,
        0,
        &bad_tok,
        &bad_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"bad-pkg-1".to_vec(),
            content_id: object_id(Kind::Chunk, b"bad-1"),
            metadata: b"bm1".to_vec(),
            attested_at: start_t,
            kind: EntryKind::Live,
        }],
    );
    bad_seg1.header.signature[0] ^= 0xFF;

    for (writer, seg) in [
        (b"good-w".as_slice(), &good_seg1),
        (b"rev-w".as_slice(), &rev_seg1),
        (b"bad-w".as_slice(), &bad_seg1),
    ] {
        let key = WalKey::Segment {
            domain: Domain::Public,
            writer: writer.to_vec(),
            seq: 1,
        }
        .render()
        .unwrap_or_else(|e| panic!("wal key: {e}"));
        let _ = bucket
            .create(
                &key,
                Bytes::from(seg.encode().unwrap_or_else(|e| panic!("{e}"))),
            )
            .await;
    }

    // 2. Run `Compactor::run_once()`: `bad-w` CBOR-valid bad-sig WAL must NOT wedge
    //    `good-w` or `rev-w`, and manifest seq 1 is published!
    let make_compactor = |now: u64, b: MemoryBucket| -> Compactor<MemoryBucket> {
        let keys = CompactorKeys::new(snap_seed, ts_seed).unwrap_or_else(|e| panic!("{e}"));
        let mut cfg = CompactorConfig::with_defaults("conf-compactor", Domain::Public, keys);
        cfg.issuer_keys = vec![issuer.verifying_key().to_bytes().to_vec()];
        let store = TypedStore::from_parts(b, OpenMode::CreateSwap);
        Compactor::from_store(store, Arc::new(ManualClock::new(now, now)), cfg)
            .unwrap_or_else(|e| panic!("Compactor::from_store failed: {e}"))
    };

    let t1 = start_t + 10;
    bucket.set_now(t1);
    let r1 = make_compactor(t1, bucket.clone())
        .run_once()
        .await
        .unwrap_or_else(|e| panic!("compact seq 1 failed: {e}"));
    assert_eq!(r1.manifest_seq, 1);
    assert_eq!(r1.records_retained, 2);

    // 3. Inject an unsigned higher-seq manifest (seq=99 with NO snapshot):
    //    `Compactor` MUST ignore it and advance cleanly from seq=1 -> seq=2!
    let bogus_man = CatalogManifest {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        seq: 99,
        prev_seq: 1,
        prev_manifest_hash: GENESIS_HASH,
        tree_root: Digest::ZERO,
        pack_dir_root: Digest::ZERO,
        watermarks: Vec::new(),
        recall_root: RecallSet::empty().root(),
        hotcache_hash: Digest::ZERO,
        compactor_epoch: 1,
        created_at: t1,
    };
    let bogus_key = CatalogKey::Manifest {
        domain: Domain::Public,
        epoch: 1,
        seq: 99,
    }
    .render()
    .unwrap_or_else(|e| panic!("bogus key: {e}"));
    let _ = bucket
        .create(
            &bogus_key,
            Bytes::from(bogus_man.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;

    // 4. Add a `TokenId` recall for `rev_tok` and append good-w seq=2, then compact seq=2
    //    (which evicts `rev-pkg-1` from L1 seq=2, while seq=1 still contains it!).
    let t2 = start_t + 60;
    bucket.set_now(t2);
    let rev_entry = RecallEntry {
        target: RecallTarget::TokenId {
            id: rev_tok_id,
            token_expiry: rev_tok.root.expiry,
        },
        reason: b"token-drain-test".to_vec(),
        recalled_at: t2,
    };
    let rev_bytes = rev_entry
        .encode()
        .unwrap_or_else(|e| panic!("enc rev: {e}"));
    let rev_id = Digest::new(*blake3::hash(&rev_bytes).as_bytes());
    let rev_key = CatalogKey::Recall {
        domain: Domain::Public,
        id: rev_id,
    }
    .render()
    .unwrap_or_else(|e| panic!("rev key: {e}"));
    let _ = bucket.create(&rev_key, Bytes::from(rev_bytes)).await;

    let (good_seg2, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"good-w",
        2,
        good_h1,
        1,
        &good_tok,
        &good_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"good-pkg-2".to_vec(),
            content_id: object_id(Kind::Chunk, b"good-2"),
            metadata: b"m2".to_vec(),
            attested_at: t2,
            kind: EntryKind::Live,
        }],
    );
    let g2_key = WalKey::Segment {
        domain: Domain::Public,
        writer: b"good-w".to_vec(),
        seq: 2,
    }
    .render()
    .unwrap_or_else(|e| panic!("g2 key: {e}"));
    let _ = bucket
        .create(
            &g2_key,
            Bytes::from(good_seg2.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;

    // Delete the bogus seq=99 manifest before GC testing, after verifying Compactor rejects it.
    let t_c2 = start_t + 500;
    bucket.set_now(t_c2);
    let r2 = make_compactor(t_c2, bucket.clone())
        .run_once()
        .await
        .unwrap_or_else(|e| panic!("compact seq 2 failed: {e}"));
    assert_eq!(
        r2.manifest_seq, 2,
        "Compactor must ignore unsigned higher-seq manifest 99 and advance to seq 2"
    );
    let _ = bucket.delete(&bogus_key).await;

    // 5. At `t_c2 + 60` (`seq=2` is listed & YOUNG, `< grace`):
    //    - `TokenId` recall time gate has PASSED (`t_c2 + 60 = start_t + 560 >= start_t + 500`),
    //    - `seq=1` STILL exists and contains `rev-pkg-1`,
    //    - `Collector::run_cycle()` MUST quarantine `bad-w` seq=1 without aborting GC,
    //      MUST NOT delete `seq=1` yet, and MUST RETAIN the `TokenId` recall!
    let t_mid = t_c2 + 60;
    bucket.set_now(t_mid);
    let gc_cfg = GcConfig {
        holder: "conf-gc".to_owned(),
        timing,
        lease_term_secs: 300,
        safety_margin_secs: 60,
        dry_run: false,
        snapshot_keys: vec![
            SigningKey::from_bytes(&snap_seed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
        ],
        issuer_keys: vec![issuer.verifying_key().to_bytes().to_vec()],
    };
    let run_gc = |now: u64, b: MemoryBucket, cfg: GcConfig| async move {
        let store = TypedStore::from_parts(b, OpenMode::ReadWrite);
        let collector = Collector::new(
            store,
            Arc::new(ManualClock::new(now, now)),
            Arc::new(CounterNonceSource::new([0u8; 8], 1)),
            cfg,
        );
        collector
            .run_cycle()
            .await
            .unwrap_or_else(|e| panic!("Collector::run_cycle failed at {now}: {e}"))
    };

    let gc_mid = run_gc(t_mid, bucket.clone(), gc_cfg.clone()).await;
    assert!(
        gc_mid.wals_quarantined >= 1,
        "Collector must quarantine CBOR-valid bad-sig WAL cleanly"
    );
    assert_eq!(
        gc_mid.manifests_deleted, 0,
        "seq=1 must not be deleted while seq=2 is younger than grace"
    );
    assert_eq!(
        gc_mid.recalls_pruned, 0,
        "TokenId recall MUST be retained while seq=1 is still listed"
    );
    assert!(
        bucket.get(&rev_key).await.unwrap_or(None).is_some(),
        "TokenId recall object must remain on disk while seq=1 references it"
    );

    // 6. Append `good-w` seq=3 and compact `seq=3` so we have a 3-manifest
    //    chain (`seq=1, 2, 3`) while `good-w` seq=2 still pins `base_l1_epoch = 1`:
    //    - First GC cycle (`gc_late_1`) deletes `good-w` seq=2 and quarantined
    //      `bad-w` seq=1, and MUST REFUSE deleting BOTH `seq=1` (WAL-pinned)
    //      AND `seq=2` (out-of-order interior hole refusal!).
    //    - Next GC cycle (`gc_late_2`) sees no WAL pinning `seq=1` and deletes
    //      `seq=1` and `seq=2` in strict tail order.
    //    - Final GC cycle (`gc_late_3`) sees `seq=1` gone and prunes the now-
    //      drained `TokenId` recall!
    let t3 = t_c2 + 400;
    bucket.set_now(t3);
    let (_, good_h2) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"good-w",
        2,
        good_h1,
        1,
        &good_tok,
        &good_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"good-pkg-2".to_vec(),
            content_id: object_id(Kind::Chunk, b"good-2"),
            metadata: b"m2".to_vec(),
            attested_at: t2,
            kind: EntryKind::Live,
        }],
    );
    let (good_seg3, _) = make_signed_wal_seg(
        &catalog_id,
        &Domain::Public,
        b"good-w",
        3,
        good_h2,
        2,
        &good_tok,
        &good_holder,
        vec![WalEntry {
            ns: b"nix".to_vec(),
            key: b"good-pkg-3".to_vec(),
            content_id: object_id(Kind::Chunk, b"good-3"),
            metadata: b"m3".to_vec(),
            attested_at: t3,
            kind: EntryKind::Live,
        }],
    );
    let g3_key = WalKey::Segment {
        domain: Domain::Public,
        writer: b"good-w".to_vec(),
        seq: 3,
    }
    .render()
    .unwrap_or_else(|e| panic!("g3 key: {e}"));
    let _ = bucket
        .create(
            &g3_key,
            Bytes::from(good_seg3.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;
    let r3 = make_compactor(t3, bucket.clone())
        .run_once()
        .await
        .unwrap_or_else(|e| panic!("compact seq 3 failed: {e}"));
    assert_eq!(r3.manifest_seq, 3);

    // Advance past grace for all 3 manifests (`t_late = t3 + timing.grace + 100`):
    let t_late = t3 + timing.grace + 100;
    bucket.set_now(t_late);
    let gc_late_1 = run_gc(t_late, bucket.clone(), gc_cfg.clone()).await;
    assert!(
        gc_late_1.quarantined_wals_deleted >= 1,
        "aged quarantined WAL must be deleted"
    );
    assert!(
        gc_late_1.wals_deleted >= 2,
        "compacted WAL segments seq=2 and seq=3 must be deleted once past grace"
    );
    assert_eq!(
        gc_late_1.manifests_deleted, 0,
        "Collector must refuse deleting seq=1 (WAL-pinned) AND must refuse out-of-order deletion of seq=2 while seq=1 remains"
    );
    let t_late_2 = t_late + 310;
    bucket.set_now(t_late_2);
    let gc_late_2 = run_gc(t_late_2, bucket.clone(), gc_cfg.clone()).await;
    assert_eq!(
        gc_late_2.manifests_deleted, 2,
        "once WAL pins are removed, Collector deletes superseded tail manifests seq=1 and seq=2 in order"
    );
    let t_late_3 = t_late_2 + 310;
    bucket.set_now(t_late_3);
    let gc_late_3 = run_gc(t_late_3, bucket.clone(), gc_cfg.clone()).await;
    assert_eq!(
        gc_late_3.recalls_pruned, 1,
        "drained TokenId recall must be pruned once seq=1 is deleted"
    );
    assert!(
        bucket.get(&rev_key).await.unwrap_or(None).is_none(),
        "pruned TokenId recall must be removed from store"
    );

    // 7. Verify `<domain>/PROBE/<nonce>` GC sweep on real `FsStore`:
    //    - Young probes (`mtime` just created) are kept (`probes_deleted == 0`),
    //    - Probes whose filesystem `mtime` is older than `timing.grace` are swept
    //      across root `PROBE/`, `public/PROBE/`, and `private/<dom>/PROBE/` (`probes_deleted == 3`).
    let root_probe = StoreKey::Probe([0x11; 16])
        .render()
        .unwrap_or_else(|e| panic!("{e}"));
    let pub_probe = StoreKey::DomainProbe {
        domain: Domain::Public,
        nonce: [0x22; 16],
    }
    .render()
    .unwrap_or_else(|e| panic!("{e}"));
    let priv_probe = StoreKey::DomainProbe {
        domain: Domain::Private(b"team-a".to_vec()),
        nonce: [0x33; 16],
    }
    .render()
    .unwrap_or_else(|e| panic!("{e}"));

    let fs_dir_early = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let fs_store_early =
        FsStore::open(fs_dir_early.path()).unwrap_or_else(|e| panic!("FsStore: {e}"));
    let _ = fs_store_early
        .create(
            "STORE",
            Bytes::from(store_rec.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;
    for key in [&root_probe, &pub_probe, &priv_probe] {
        let _ = fs_store_early
            .create(key, Bytes::from_static(b"probe"))
            .await;
    }
    let fs_gc_early = Collector::new(
        TypedStore::from_parts(fs_store_early.clone(), OpenMode::ReadWrite),
        Arc::new(ManualClock::new(0, 0)),
        Arc::new(CounterNonceSource::new([0u8; 8], 1)),
        gc_cfg.clone(),
    )
    .run_cycle()
    .await
    .unwrap_or_else(|e| panic!("fs early gc: {e}"));
    assert_eq!(fs_gc_early.probes_deleted, 0);

    let fs_dir_late = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let fs_store_late =
        FsStore::open(fs_dir_late.path()).unwrap_or_else(|e| panic!("FsStore: {e}"));
    let _ = fs_store_late
        .create(
            "STORE",
            Bytes::from(store_rec.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;
    for key in [&root_probe, &pub_probe, &priv_probe] {
        let _ = fs_store_late
            .create(key, Bytes::from_static(b"probe"))
            .await;
    }
    let listed = fs_store_late
        .list_prefix("PROBE/")
        .await
        .unwrap_or_else(|e| panic!("list_prefix: {e}"));
    let probe_mtime_secs = listed.first().map_or(0, |e| e.modified);
    let old_mtime_secs = probe_mtime_secs.saturating_sub(timing.grace + 120);
    let old_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(old_mtime_secs);
    // Backdate every probe object (`f_*.obj`) and its metadata sidecar
    // (`m_*.obj` bytes 8..24 = created/modified LE u64) under `FsStore`'s
    // `objects/` tree past `timing.grace`.
    let mut stack = vec![fs_dir_late.path().join("objects")];
    let mut backdated_objs = 0usize;
    let mut backdated_meta = 0usize;
    while let Some(dir) = stack.pop() {
        let rd =
            std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
        for entry in rd {
            let entry = entry.unwrap_or_else(|e| panic!("dir entry: {e}"));
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.to_string_lossy().contains("PROBE")
                && let Some(fname) = p.file_name().and_then(|n| n.to_str())
            {
                if fname.starts_with("f_") && fname.ends_with(".obj") {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .open(&p)
                        .unwrap_or_else(|e| panic!("open probe {}: {e}", p.display()));
                    file.set_modified(old_mtime)
                        .unwrap_or_else(|e| panic!("set_modified {}: {e}", p.display()));
                    backdated_objs += 1;
                } else if fname.starts_with("m_") && fname.ends_with(".obj") {
                    let mut raw = std::fs::read(&p)
                        .unwrap_or_else(|e| panic!("read sidecar {}: {e}", p.display()));
                    if raw.len() >= 24 {
                        raw[8..16].copy_from_slice(&old_mtime_secs.to_le_bytes());
                        raw[16..24].copy_from_slice(&old_mtime_secs.to_le_bytes());
                        std::fs::write(&p, raw)
                            .unwrap_or_else(|e| panic!("write sidecar {}: {e}", p.display()));
                        backdated_meta += 1;
                    }
                }
            }
        }
    }
    assert_eq!(backdated_objs, 3, "expected 3 FsStore probe object files");
    assert_eq!(backdated_meta, 3, "expected 3 FsStore probe sidecar files");
    let fs_gc_after = Collector::new(
        TypedStore::from_parts(fs_store_late.clone(), OpenMode::ReadWrite),
        Arc::new(ManualClock::new(0, 0)),
        Arc::new(CounterNonceSource::new([0u8; 8], 2)),
        gc_cfg,
    )
    .run_cycle()
    .await
    .unwrap_or_else(|e| panic!("fs late gc: {e}"));
    assert_eq!(
        fs_gc_after.probes_deleted, 3,
        "Collector on FsStore must sweep root, public/PROBE, and private/<dom>/PROBE after grace"
    );
    for key in [&root_probe, &pub_probe, &priv_probe] {
        assert!(
            fs_store_late.get(key).await.unwrap_or(None).is_none(),
            "probe `{key}` must be deleted after grace"
        );
    }
}

// ===========================================================================
// 3. `EdgeRuntime` (`terrane-edge`) Daemon-Level Conformance Adapter
// ===========================================================================

#[derive(Clone)]
struct MapEdgeBucket {
    objects: BTreeMap<String, Vec<u8>>,
}

impl EdgeBucketReader for MapEdgeBucket {
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
        Ok(self.objects.get(key).cloned())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
        Ok(self
            .objects
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

#[allow(clippy::too_many_arguments)]
fn make_edge_req(
    token: &Token,
    holder: &SigningKey,
    method: &[u8],
    raw_target: &[u8],
    body: Vec<u8>,
    selector_hdr: Option<Vec<u8>>,
    selector_cbor: &[u8],
    now: u64,
    nonce_num: u64,
) -> EdgeHttpRequest {
    let auth_hdr = encode_authorization_header(token).unwrap_or_else(|e| panic!("auth: {e}"));
    let wire_method = WireMethod::parse(method).unwrap_or_else(|| panic!("bad method"));
    let (p, q) = cut_target(raw_target);
    let route = Route::parse(wire_method, p, q).unwrap_or_else(|| panic!("bad route"));
    let authz_req = route.required().unwrap_or(AuthzRequest {
        domain: Domain::Public,
        ref_name: None,
        verb: Verb::Read,
    });
    let mut nonce = vec![0u8; 16];
    nonce[..8].copy_from_slice(&nonce_num.to_le_bytes());
    let stub = Proof {
        timestamp: now,
        nonce,
        signature: Vec::new(),
    };
    let env = Envelope::of_with_selector(method, raw_target, &body, &stub, selector_cbor);
    let proof =
        sign_proof_ed25519(token, holder, &authz_req, &env).unwrap_or_else(|e| panic!("{e}"));
    let proof_hdr = proof.encode_header().unwrap_or_else(|e| panic!("{e}"));
    EdgeHttpRequest {
        method: method.to_vec(),
        raw_target: raw_target.to_vec(),
        authorization: Some(auth_hdr),
        terrane_proof: Some(proof_hdr),
        terrane_selector: selector_hdr,
        range: None,
        invalid_range: false,
        body,
    }
}

#[tokio::test]
async fn edge_runtime_replays_edge_conformance_vectors() {
    let edge_vectors = discover_vectors(&vectors_root(), "edge")
        .unwrap_or_else(|e| panic!("discover edge vectors: {e}"));
    let expected_status = |name: &str| -> u16 {
        let Some(pair) = edge_vectors.iter().find(|p| p.name == name) else {
            panic!("missing formal edge vector `{name}`");
        };
        pair.expected
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or_else(|| panic!("edge vector `{name}` missing integer status"))
    };

    let now = 1_700_030_000u64;
    let issuer = SigningKey::from_bytes(&[0x41; 32]);
    let holder = SigningKey::from_bytes(&[0x42; 32]);
    let snap_sk = SigningKey::from_bytes(&[0x43; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x44; 32]);

    let store_rec = StoreRecord::new([0xE9; 16]);
    let store_bytes = store_rec.encode().unwrap_or_else(|e| panic!("{e}"));
    let catalog_id = store_rec.catalog_id().to_vec();

    let reader_tok = issue_test_token(
        &issuer,
        &holder,
        b"edge-reader",
        None,
        vec![grant(Domain::Public, "**", vec![Verb::Read])],
        now + 3600,
    );

    // Seed objects via MemoryBucket then copy into `MapEdgeBucket`.
    let mem = MemoryBucket::with_clock(now, 0);
    let _ = mem.create("STORE", Bytes::from(store_bytes.clone())).await;

    let mut pb = PackBuilder::new();
    let chunk_body = PackBody::store_raw(Kind::Chunk, b"edge-pack-chunk-data".to_vec());
    let chunk_id = chunk_body.id;
    pb.add(chunk_body).unwrap_or_else(|e| panic!("{e}"));
    let pack_bytes = pb.close().unwrap_or_else(|e| panic!("{e}"));
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let scanned = PackScanner::scan(&pack_bytes).unwrap_or_else(|e| panic!("{e}"));
    let pidx = index_for(&pack_bytes, &scanned).unwrap_or_else(|e| panic!("{e}"));
    let pidx_bytes = encode_index(&pidx).unwrap_or_else(|e| panic!("{e}"));
    let nonce = [0x88; NONCE_BYTES];
    let _ = mem
        .create(
            &StoreKey::Pack {
                domain: Domain::Public,
                id: pack_id,
                nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("{e}")),
            Bytes::from(pack_bytes),
        )
        .await;
    let _ = mem
        .create(
            &StoreKey::Index {
                domain: Domain::Public,
                id: pack_id,
                nonce,
            }
            .render()
            .unwrap_or_else(|e| panic!("{e}")),
            Bytes::from(pidx_bytes.clone()),
        )
        .await;

    let hit_rec = Record {
        rkey: RecordKey {
            ns: b"nix".to_vec(),
            key: b"abc-pkg".to_vec(),
            variant_id: object_id(Kind::Chunk, b"edge-var-1"),
        },
        val: EntryValue {
            content_id: chunk_id,
            unsigned_payload_hash: chunk_id,
            writer_token_id: object_id(Kind::Token, b"w"),
            metadata: b"nar-meta".to_vec(),
            origin_claims: Vec::new(),
            attested_at: now - 5,
            kind: EntryKind::Live,
        },
    };
    let _ = seed_l1_catalog(
        &mem,
        &catalog_id,
        &Domain::Public,
        5,
        &[hit_rec],
        &snap_sk,
        &ts_sk,
        now,
        false,
    )
    .await;

    // Also plant an unsigned higher-seq manifest (seq=6, NO snapshot) so we prove
    // `EdgeRuntime` rejects unsigned higher-seq snapshots and falls back to seq=5!
    let unsigned_m6 = CatalogManifest {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        seq: 6,
        prev_seq: 5,
        prev_manifest_hash: GENESIS_HASH,
        tree_root: Digest::ZERO,
        pack_dir_root: Digest::ZERO,
        watermarks: Vec::new(),
        recall_root: RecallSet::empty().root(),
        hotcache_hash: Digest::ZERO,
        compactor_epoch: 1,
        created_at: now,
    };
    let _ = mem
        .create(
            &CatalogKey::Manifest {
                domain: Domain::Public,
                epoch: 1,
                seq: 6,
            }
            .render()
            .unwrap_or_else(|e| panic!("{e}")),
            Bytes::from(unsigned_m6.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;

    let mut objects = BTreeMap::new();
    for entry in mem.list_prefix("").await.unwrap_or_else(|e| panic!("{e}")) {
        if let Some(got) = mem.get(&entry.key).await.unwrap_or(None) {
            objects.insert(entry.key, got.value.to_vec());
        }
    }

    let sigv4 = SigV4Config {
        endpoint: "https://s3.conformance.invalid".to_owned(),
        bucket: "terrane-edge-conf".to_owned(),
        region: "us-east-1".to_owned(),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        session_token: None,
        path_style: true,
    };
    let mut cfg = EdgeRuntimeConfig::new(
        "https://home.example/".to_owned(),
        vec![issuer.verifying_key().to_bytes().to_vec()],
        sigv4,
    );
    cfg.catalog_id = catalog_id;
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];

    let runtime = EdgeRuntime::new(cfg, MapEdgeBucket { objects });

    // 1. `store-info`: 200 with exact STORE bytes.
    let resp = runtime
        .handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/store".to_vec(),
                authorization: None,
                terrane_proof: None,
                terrane_selector: None,
                range: None,
                invalid_range: false,
                body: Vec::new(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("store-info: {e}"));
    assert_eq!(resp.status, expected_status("store-info"));
    assert_eq!(resp.body, store_bytes);

    // 2. `no-token`: 404.
    let resp = runtime
        .handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/public/catalog/nix/abc-pkg".to_vec(),
                authorization: None,
                terrane_proof: None,
                terrane_selector: None,
                range: None,
                invalid_range: false,
                body: Vec::new(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("no-token: {e}"));
    assert_eq!(resp.status, expected_status("no-token"));

    // 3. Unserved routes -> 421 (`has-not-served`, `catalog-scan-not-served`, `wal-append-not-served`).
    for (method, target, vec_name, n) in [
        (
            b"POST".as_slice(),
            b"/v1/public/has".as_slice(),
            "has-not-served",
            1u64,
        ),
        (
            b"GET".as_slice(),
            b"/v1/public/catalog/nix?prefix=a&n=10".as_slice(),
            "catalog-scan-not-served",
            2u64,
        ),
        (
            b"POST".as_slice(),
            b"/v1/public/wal/w1".as_slice(),
            "wal-append-not-served",
            3u64,
        ),
    ] {
        let req = make_edge_req(
            &reader_tok,
            &holder,
            method,
            target,
            Vec::new(),
            None,
            &[],
            now,
            n,
        );
        let resp = runtime
            .handle(now, &req)
            .await
            .unwrap_or_else(|e| panic!("{vec_name}: {e}"));
        assert_eq!(resp.status, expected_status(vec_name));
    }

    // 4. `index` -> 200 with exact index bytes.
    let idx_target = format!("/v1/public/packs/{}.idx", format_digest(&pack_id));
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"GET",
        idx_target.as_bytes(),
        Vec::new(),
        None,
        &[],
        now,
        4,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("index: {e}"));
    assert_eq!(resp.status, expected_status("index"));
    assert_eq!(resp.body, pidx_bytes);

    // 5. `pack-redirect` -> 307 redirect with SigV4 presigned URL.
    let pack_target = format!("/v1/public/packs/{}", format_digest(&pack_id));
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"GET",
        pack_target.as_bytes(),
        Vec::new(),
        None,
        &[],
        now,
        5,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("pack-redirect: {e}"));
    assert_eq!(resp.status, expected_status("pack-redirect"));
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("location") && v.contains("X-Amz-Signature=")),
        "307 pack redirect must include SigV4 presigned Location"
    );

    // 6. `pack-other-domain` -> 404.
    let priv_pack_target = format!("/v1/private/other/packs/{}", format_digest(&pack_id));
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"GET",
        priv_pack_target.as_bytes(),
        Vec::new(),
        None,
        &[],
        now,
        6,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("pack-other-domain: {e}"));
    assert_eq!(resp.status, expected_status("pack-other-domain"));

    // 7. `presign` -> 200 with presigned link for existing range and None for absent pack.
    let presign_body = encode_presign_request(&[
        PresignRange::for_digest(pack_id, 0, 16),
        PresignRange::for_digest(object_id(Kind::Pack, b"absent"), 0, 16),
    ])
    .unwrap_or_else(|e| panic!("presign body: {e}"));
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"POST",
        b"/v1/public/presign",
        presign_body,
        None,
        &[],
        now,
        7,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("presign: {e}"));
    assert_eq!(resp.status, expected_status("presign"));
    let links = decode_presign_response(&resp.body).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(links.len(), 2);
    assert!(links[0].is_some());
    assert!(links[1].is_none());

    // 8. `catalog-hotcache-hit` -> 200 with exact CatalogRow (even with unsigned seq=6 present!).
    let valid_sel = CatalogSelector {
        tiers: vec![CatalogTier {
            name: b"default".to_vec(),
            required_labels: Vec::new(),
            priority: 0,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    };
    let sel_cbor = encode_selector(&valid_sel).unwrap_or_else(|e| panic!("{e}"));
    let sel_hdr = encode_selector_header_bytes(&sel_cbor);
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"GET",
        b"/v1/public/catalog/nix/abc-pkg",
        Vec::new(),
        Some(sel_hdr),
        &sel_cbor,
        now,
        8,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("hotcache hit: {e}"));
    assert_eq!(resp.status, expected_status("catalog-hotcache-hit"));
    let row = decode_catalog_row(&resp.body).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(row.key, b"abc-pkg");
    assert_eq!(row.content_id, chunk_id);

    // 9. `catalog-hotcache-miss-421` -> 421.
    let req = make_edge_req(
        &reader_tok,
        &holder,
        b"GET",
        b"/v1/public/catalog/nix/missing-key",
        Vec::new(),
        None,
        &[],
        now,
        9,
    );
    let resp = runtime
        .handle(now, &req)
        .await
        .unwrap_or_else(|e| panic!("hotcache miss: {e}"));
    assert_eq!(resp.status, expected_status("catalog-hotcache-miss-421"));

    // 10. Malformed `Terrane-Selector` returns 400 on BOTH present AND absent catalog keys.
    let bad_cbor = [0xFFu8, 0x00, 0xAA];
    let bad_hdr = encode_selector_header_bytes(&bad_cbor);
    for (target, vec_name, n) in [
        (
            b"/v1/public/catalog/nix/abc-pkg".as_slice(),
            "malformed-selector-present-key-rejected",
            10u64,
        ),
        (
            b"/v1/public/catalog/nix/missing-key".as_slice(),
            "malformed-selector-absent-key-rejected",
            11u64,
        ),
    ] {
        let req = make_edge_req(
            &reader_tok,
            &holder,
            b"GET",
            target,
            Vec::new(),
            Some(bad_hdr.clone()),
            &bad_cbor,
            now,
            n,
        );
        let resp = runtime
            .handle(now, &req)
            .await
            .unwrap_or_else(|e| panic!("{vec_name}: {e}"));
        assert_eq!(resp.status, expected_status(vec_name));
    }
}

// ===========================================================================
// 4. `HostCacheDaemon` & `IndexedQueues` (`terrane-cached`) Conformance
// ===========================================================================

struct MapUpstream {
    objects: BTreeMap<(Kind, Digest), Bytes>,
}

#[async_trait]
impl UpstreamFetcher for MapUpstream {
    async fn fetch_blob(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(self.objects.get(&(kind, *id)).cloned())
    }
}

#[test]
fn terrane_cached_indexed_queues_replays_all_evict_vectors() {
    let pairs = discover_vectors(&vectors_root(), "evict")
        .unwrap_or_else(|e| panic!("discover evict vectors: {e}"));
    assert!(!pairs.is_empty());

    for pair in &pairs {
        let capacity = pair
            .input
            .get("capacity")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("evict/{} missing capacity", pair.name));
        let mut q: IndexedQueues<String> = IndexedQueues::empty(capacity);

        let parse_items = |field: &str| -> Vec<terrane_host_model::evict::QueueItem<String>> {
            pair.input
                .get(field)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|item| terrane_host_model::evict::QueueItem {
                            key: item
                                .get("key")
                                .and_then(Value::as_str)
                                .unwrap_or_else(|| panic!("missing key"))
                                .to_owned(),
                            size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                            accessed: item
                                .get("accessed")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let init_prob = parse_items("probation");
        let init_main = parse_items("main");

        // Promote pre-seeded `main` items in order via public `IndexedQueues`
        // operations (pinning already-promoted `main` keys so each single-step
        // `plan_in_place` promotes the probation head into `main`).
        let mut promoted_keys = BTreeSet::new();
        for item in &init_main {
            q.insert_in_place(item.key.clone(), item.size);
            q.access_in_place(&item.key);
            let _ = q.plan_in_place(|k| promoted_keys.contains(k), 1, 1);
            promoted_keys.insert(item.key.clone());
        }
        for item in &init_main {
            if item.accessed {
                q.access_in_place(&item.key);
            }
        }
        for item in &init_prob {
            q.insert_in_place(item.key.clone(), item.size);
            if item.accessed {
                q.access_in_place(&item.key);
            }
        }
        assert_eq!(
            q.snapshot_queues(),
            (init_prob, init_main),
            "evict/{}: initial IndexedQueues state mismatch",
            pair.name
        );

        if let Some(events) = pair.input.get("events").and_then(Value::as_array) {
            for ev in events {
                let op = ev.get("do").and_then(Value::as_str).unwrap_or("");
                match op {
                    "insert" => {
                        let k = ev
                            .get("key")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let sz = ev.get("size").and_then(Value::as_u64).unwrap_or(0);
                        q.insert_in_place(k, sz);
                    }
                    "access" => {
                        let k = ev.get("key").and_then(Value::as_str).unwrap_or("");
                        q.access_in_place(&k.to_owned());
                    }
                    "forget" => {
                        let k = ev.get("key").and_then(Value::as_str).unwrap_or("");
                        q.forget_in_place(&k.to_owned());
                    }
                    other => panic!("evict/{}: unknown event `{other}`", pair.name),
                }
            }
        }

        let pinned: BTreeSet<String> = pair
            .input
            .get("pinned")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let limit = pair.input.get("limit").and_then(Value::as_u64).unwrap_or(0) as usize;
        let need = pair.input.get("need").and_then(Value::as_u64).unwrap_or(0);

        let plan = if let Some(cov_arr) = pair.input.get("covered").and_then(Value::as_array) {
            let covered: BTreeSet<String> = cov_arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            q.plan_preferring_in_place(|k| pinned.contains(k), |k| covered.contains(k), limit, need)
        } else {
            q.plan_in_place(|k| pinned.contains(k), limit, need)
        };

        let (prob, main) = q.snapshot_queues();
        let render_items = |items: &[terrane_host_model::evict::QueueItem<String>]| {
            items
                .iter()
                .map(|it| {
                    json!({
                        "key": it.key,
                        "size": it.size,
                        "accessed": it.accessed,
                    })
                })
                .collect::<Vec<_>>()
        };
        let freed: u64 = plan.victims.iter().map(|v| v.size).sum();
        let actual = json!({
            "victims": plan
                .victims
                .iter()
                .map(|v| json!({ "key": v.key, "size": v.size }))
                .collect::<Vec<_>>(),
            "freed": freed,
            "examined": plan.examined,
            "satisfied": plan.satisfied,
            "probation": render_items(&prob),
            "main": render_items(&main),
        });
        if let Err(err) = assert_json_eq("evict", &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }
}

#[tokio::test]
async fn host_cache_daemon_replays_lease_grace_quota_and_eviction() {
    let root = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    prepare_cache_directory_layout(root.path()).unwrap_or_else(|e| panic!("layout: {e}"));
    let sock_dir = tempfile::tempdir().unwrap_or_else(|e| panic!("sockdir: {e}"));
    let sock_path = sock_dir.path().join("seal.sock");
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));

    let sealer = Arc::new(
        Sealer::open_for_tests_without_kernel_verity(root.path())
            .unwrap_or_else(|e| panic!("sealer: {e}")),
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let sealer_srv = Arc::clone(&sealer);
    let srv = std::thread::spawn(move || {
        serve_listener_until(&listener, None, &sealer_srv, &shutdown_srv)
    });

    // Three 16 KiB chunks vs a 32 KiB quota ceiling (room for 2 chunks at a time).
    let c1 = vec![0x11u8; 16 * 1024];
    let c2 = vec![0x22u8; 16 * 1024];
    let c3 = vec![0x33u8; 16 * 1024];
    let id1 = object_id(Kind::Chunk, &c1);
    let id2 = object_id(Kind::Chunk, &c2);
    let id3 = object_id(Kind::Chunk, &c3);

    let mut objects = BTreeMap::new();
    objects.insert((Kind::Chunk, id1), Bytes::from(c1.clone()));
    objects.insert((Kind::Chunk, id2), Bytes::from(c2.clone()));
    objects.insert((Kind::Chunk, id3), Bytes::from(c3.clone()));

    let upstream: Arc<dyn UpstreamFetcher> = Arc::new(MapUpstream { objects });
    let client = SealerClient::connect(&sock_path, None).unwrap_or_else(|e| panic!("connect: {e}"));
    let clock = Arc::new(ManualHostClock::new(1_000));
    let host_clock: Arc<dyn HostClock> = Arc::clone(&clock) as Arc<dyn HostClock>;
    let grace_secs = 60u64;
    let daemon = HostCacheDaemon::open(
        HostCacheConfig::new(root.path().to_path_buf(), 32 * 1024, grace_secs),
        client,
        upstream,
        host_clock,
    )
    .unwrap_or_else(|e| panic!("HostCacheDaemon::open: {e}"));
    daemon
        .startup_recover(false)
        .await
        .unwrap_or_else(|e| panic!("startup_recover: {e}"));

    // 1. Acquire durable leases pinning BOTH c1 and c2, and admit them up to quota (32 KiB).
    let (lease1, _) = daemon
        .acquire_lease(vec![id1], 300)
        .await
        .unwrap_or_else(|e| panic!("lease1: {e}"));
    let (lease2, _) = daemon
        .acquire_lease(vec![id2], 300)
        .await
        .unwrap_or_else(|e| panic!("lease2: {e}"));
    let got1 = daemon
        .fetch_or_load_object(Kind::Chunk, id1)
        .await
        .unwrap_or_else(|e| panic!("fetch c1: {e}"));
    assert_eq!(got1, c1);
    let got2 = daemon
        .fetch_or_load_object(Kind::Chunk, id2)
        .await
        .unwrap_or_else(|e| panic!("fetch c2: {e}"));
    assert_eq!(got2, c2);

    // 2. While BOTH leases are active, admitting c3 MUST fail closed with QuotaExceeded!
    let err_pinned = daemon.fetch_or_load_object(Kind::Chunk, id3).await;
    assert!(
        err_pinned.is_err(),
        "admitting c3 while all 32 KiB are lease-pinned must fail with QuotaExceeded"
    );

    // 3. Release lease1 -> enters grace window (`grace_secs = 60`): c3 STILL fails during grace!
    daemon
        .release_lease(lease1)
        .await
        .unwrap_or_else(|e| panic!("release lease1: {e}"));
    clock.advance(grace_secs - 1);
    let err_grace = daemon.fetch_or_load_object(Kind::Chunk, id3).await;
    assert!(
        err_grace.is_err(),
        "c1 must remain protected during its post-release grace window"
    );

    // 4. Advance past grace (`+2s`): c1 is now evictable while c2 remains pinned by lease2;
    //    admitting c3 succeeds by evicting c1 and keeping total bytes <= 32 KiB!
    clock.advance(2);
    let got3 = daemon
        .fetch_or_load_object(Kind::Chunk, id3)
        .await
        .unwrap_or_else(|e| panic!("fetch c3 after grace: {e}"));
    assert_eq!(got3, c3);
    let stats = daemon
        .snapshot_stats()
        .unwrap_or_else(|e| panic!("stats: {e}"));
    assert!(
        stats.resident <= 32 * 1024,
        "resident bytes ({}) must stay within 32 KiB quota",
        stats.resident
    );

    daemon
        .release_lease(lease2)
        .await
        .unwrap_or_else(|e| panic!("release lease2: {e}"));
    drop(daemon);
    shutdown.store(true, std::sync::atomic::Ordering::Release);
    let _ = srv.join();
}
