//! Live Axum & TCP HTTP integration tests for `terraned`, covering:
//! - Gateway wire protocol, ranged pack GETs (206/416), index content-type,
//!   and private `max_pack` 413 `Cache-Control: private, no-store`
//! - Real `FsStore` persistence across daemon restarts
//! - Live `HttpGatewayClient` against a running `terraned` TCP server
//! - Real TLS certificate loading with ALPN `["h2", "http/1.1"]`
//! - Authenticated Nix binary cache (`.nar.zst` and `.nar.xz`, `HEAD` Content-Length)
//! - REAPI v2 gRPC (`GetCapabilities`, `BatchUpdateBlobs`, `FindMissingBlobs`,
//!   `BatchReadBlobs`, `UpdateActionResult`, `GetActionResult`)
//! - OCI Distribution v1.1 (upload session, cross-repo mount 202 fallback,
//!   manifest + image index + referrers + tag delete)
//! - GitHub Actions Cache v2 (Twirp + out-of-order BlockBlob + XML BlockList + download)

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, Response, StatusCode, header};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use prost::Message as _;
use tempfile::TempDir;
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Envelope, Grant, PROOF_HEADER, Pattern, Proof, RootBlock,
    SELECTOR_HEADER, Token, TokenBundle, Verb, encode_authorization_header, issue_token_ed25519,
    sign_proof_ed25519,
};
use terrane_catalog::{
    DigestTarget, Endorsement, EntryKind, FreshnessMode, GENESIS_HASH, Manifest, QuorumPolicy,
    RecallEntry, RecallSet, RecallTarget, ScopedLabel, SegmentHeader, Selector, Snapshot, Tier,
    Timestamp, TrustScope, WalEntry, WalSegment, build_hotcache_with_shards, hotcache_digest,
    merkle_root, multimap_root, segment_hash, segment_preimage,
};
use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, object_id, sha256_hash};
use terrane_edge::sigv4::SigV4Config;
use terrane_format::commit::{Ed25519StrictScheme, StoredCommit, encode_commit, sign_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::CatalogKey;
use terrane_format::node::{StoredNode, encode_node};
use terrane_format::records::StoreRecord;
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_pack::{PackBody, PackCodec, close_pack};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{Clock as _, CounterNonceSource, ManualClock, SystemClock};
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, WalAppendOutcome};
use terrane_surfaces::oci::OciNames;
use terrane_surfaces::reapi::{
    DigestAlg, REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, digest_of as reapi_digest_of,
};
use terrane_surfaces::reapi_proto::{
    ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
    BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse, COMPRESSOR_IDENTITY, COMPRESSOR_ZSTD,
    DIGEST_FUNCTION_SHA256, Directory, DirectoryNode, FileNode, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetActionResultRequest, GetCapabilitiesRequest, GetTreeRequest,
    GetTreeResponse, OutputDirectory, OutputFile, ProtoDigest, QueryWriteStatusRequest,
    ReadRequest, ReadResponse, ServerCapabilities, UpdateActionResultRequest, WriteRequest,
};
use terrane_wire::body::{
    PresignRange, decode_catalog_row, decode_catalog_scan, decode_presign_response,
    decode_wal_head, encode_presign_request, encode_recall_request, encode_selector,
    encode_selector_header,
};
use terrane_wire::route::{Method as WireMethod, Route, cut_target};
use terraned::surfaces::{SurfaceId, decode_grpc_frames, encode_grpc_frame, encode_grpc_frame_raw};
use terraned::{
    DynStore, SurfaceBearerRule, TerranedConfig, TerranedService, bind_loopback_nix_listener,
    build_router, load_tls_acceptor, serve_loopback_nix, validate_loopback_socket_addr,
};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

#[allow(clippy::too_many_arguments)]
fn make_signed_request_with_selector(
    method: HttpMethod,
    uri: &str,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    now: u64,
    nonce: [u8; 16],
    selector: Option<&Selector>,
) -> Request<Body> {
    let Ok(auth_bytes) = encode_authorization_header(token) else {
        panic!("encode auth header");
    };
    let wire_method = match method {
        HttpMethod::GET => WireMethod::Get,
        HttpMethod::PUT => WireMethod::Put,
        HttpMethod::POST => WireMethod::Post,
        _ => panic!("unsupported test method"),
    };
    let (raw_path, raw_query) = cut_target(uri.as_bytes());
    let Some(route) = Route::parse(wire_method, raw_path, raw_query) else {
        panic!("invalid route {uri}");
    };
    let Some(authz_req) = route.required() else {
        panic!("route requires no auth {uri}");
    };
    let stub_proof = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let selector_cbor = match selector {
        Some(sel) => {
            let Ok(encoded) = encode_selector(sel) else {
                panic!("encode selector");
            };
            encoded
        }
        None => Vec::new(),
    };
    let envelope = Envelope::of_with_selector(
        method.as_str().as_bytes(),
        uri.as_bytes(),
        &body,
        &stub_proof,
        &selector_cbor,
    );
    let Ok(proof) = sign_proof_ed25519(token, holder_key, &authz_req, &envelope) else {
        panic!("sign proof");
    };
    let Ok(proof_hdr) = proof.encode_header() else {
        panic!("encode proof header");
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(sel) = selector {
        let Ok(sel_hdr) = encode_selector_header(sel) else {
            panic!("encode selector header");
        };
        builder = builder.header(SELECTOR_HEADER, sel_hdr);
    }
    let Ok(req) = builder.body(Body::from(body)) else {
        panic!("build request");
    };
    req
}

fn make_signed_request(
    method: HttpMethod,
    uri: &str,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    now: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    make_signed_request_with_selector(method, uri, body, token, holder_key, now, nonce, None)
}

fn make_exposure_with_token(
    surface: SurfaceKind,
    view: &str,
    domain: Domain,
    writable: bool,
    token_file: &str,
) -> Exposure {
    Exposure {
        view: view.to_owned(),
        surface,
        endpoint: "127.0.0.1:8443".to_owned(),
        reader: ReaderMode::Following,
        writer: writable.then_some(WriterMode::OnFsync),
        token_file: token_file.to_owned(),
        retention: None,
        domain,
        selector: None,
        freshness: None,
        quota_bytes: None,
        allow_dangling: false,
    }
}

/// Collects a gRPC HTTP/2 response and returns `(status_code, body_bytes)`,
/// verifying strict gRPC-over-HTTP/2 wire framing:
/// - Non-empty responses carry `grpc-status` strictly in HTTP/2 trailers (never
///   initial headers).
/// - Empty Trailers-Only responses carry `grpc-status` in initial headers.
async fn grpc_status_and_body(resp: Response<Body>) -> (Option<String>, Bytes) {
    let initial_status = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Ok(collected) = resp.into_body().collect().await else {
        panic!("collect grpc body");
    };
    let trailer_status = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = collected.to_bytes();
    if !bytes.is_empty() {
        assert_eq!(
            initial_status, None,
            "non-empty gRPC response must NOT set grpc-status in initial headers"
        );
        (trailer_status, bytes)
    } else {
        (initial_status.or(trailer_status), bytes)
    }
}

async fn grpc_status_of(resp: Response<Body>) -> Option<String> {
    grpc_status_and_body(resp).await.0
}

fn make_exposure(surface: SurfaceKind, view: &str, domain: Domain, writable: bool) -> Exposure {
    make_exposure_with_token(surface, view, domain, writable, "/etc/terrane/token.cbor")
}

fn make_token_bundle(token: &Token, holder_key: &SigningKey) -> TokenBundle {
    TokenBundle {
        token: token.clone(),
        secret_key: holder_key.to_bytes().to_vec(),
    }
}

fn all_surface_bundles(token: &Token, holder_key: &SigningKey) -> BTreeMap<SurfaceId, TokenBundle> {
    let bundle = make_token_bundle(token, holder_key);
    let mut map = BTreeMap::new();
    for s in SurfaceId::ALL {
        map.insert(s, bundle.clone());
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn build_signed_wal_segment(
    catalog_id: &[u8],
    domain: Domain,
    writer: &[u8],
    seq: u64,
    prev_wal_hash: Digest,
    token: &Token,
    holder_key: &SigningKey,
    entries: Vec<WalEntry>,
) -> WalSegment {
    let Ok(root) = merkle_root(&entries) else {
        panic!("merkle_root");
    };
    let mut header = SegmentHeader {
        catalog_id: catalog_id.to_vec(),
        domain,
        writer_id: writer.to_vec(),
        seq,
        prev_wal_hash,
        base_l1_epoch: 0,
        delta_packs: Vec::new(),
        token: token.clone(),
        segment_merkle_root: root,
        filter_summary: Vec::new(),
        signer: holder_key.verifying_key().to_bytes().to_vec(),
        caller_token: None,
        signature: Vec::new(),
    };
    let Ok(pre) = segment_preimage(&header) else {
        panic!("segment_preimage");
    };
    header.signature = holder_key.sign(&pre).to_bytes().to_vec();
    WalSegment { header, entries }
}

fn build_genesis_l1(
    catalog_id: &[u8],
    domain: Domain,
    snap_sk: &SigningKey,
    ts_sk: &SigningKey,
    now: u64,
) -> (Manifest, Snapshot, Timestamp) {
    let empty: Vec<terrane_catalog::Record> = Vec::new();
    let Ok(tree_root) = multimap_root(&empty) else {
        panic!("empty multimap_root");
    };
    let Ok((hc, _)) = build_hotcache_with_shards(&empty, 64) else {
        panic!("empty hotcache");
    };
    let Ok(hc_hash) = hotcache_digest(&hc) else {
        panic!("empty hotcache_digest");
    };
    let recalls = RecallSet::empty();
    let manifest = Manifest {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        seq: 1,
        prev_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
        tree_root,
        pack_dir_root: GENESIS_HASH,
        watermarks: Vec::new(),
        recall_root: recalls.root(),
        hotcache_hash: hc_hash,
        compactor_epoch: 1,
        created_at: now,
    };
    let Ok(mut snap) = Snapshot::of_manifest(
        &manifest,
        recalls,
        snap_sk.verifying_key().to_bytes().to_vec(),
        Vec::new(),
    ) else {
        panic!("snapshot");
    };
    let Ok(snap_pre) = snap.preimage() else {
        panic!("snap preimage");
    };
    snap.signature = snap_sk.sign(&snap_pre).to_bytes().to_vec();
    let Ok(snap_dig) = snap.digest() else {
        panic!("snap digest");
    };
    let mut ts = Timestamp {
        catalog_id: catalog_id.to_vec(),
        domain,
        snapshot_seq: 1,
        snapshot_hash: snap_dig,
        issued_at: now,
        expires_at: now + 3600,
        signer: ts_sk.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    let Ok(ts_pre) = ts.preimage() else {
        panic!("ts preimage");
    };
    ts.signature = ts_sk.sign(&ts_pre).to_bytes().to_vec();
    (manifest, snap, ts)
}

async fn seed_genesis_l1_in_service(
    service: &TerranedService,
    catalog_id: &[u8],
    domain: Domain,
    snap_sk: &SigningKey,
    ts_sk: &SigningKey,
    now: u64,
) {
    let (manifest, snap, ts) = build_genesis_l1(catalog_id, domain.clone(), snap_sk, ts_sk, now);
    service
        .with_state_mut(|st| {
            let shelf = st.gateway.store.shelf_mut(domain);
            shelf.catalog.manifest = Some(manifest);
            shelf.catalog.snapshot = Some(snap);
            shelf.catalog.timestamp = Some(ts);
            shelf.catalog.cache_fresh = true;
        })
        .await;
}

async fn seed_genesis_l1_in_fs(
    dir: &std::path::Path,
    catalog_id: &[u8],
    domain: Domain,
    snap_sk: &SigningKey,
    ts_sk: &SigningKey,
    now: u64,
) {
    let Ok(fs) = FsStore::open(dir) else {
        panic!("open fs for genesis l1");
    };
    let (manifest, snap, ts) = build_genesis_l1(catalog_id, domain.clone(), snap_sk, ts_sk, now);
    let empty: Vec<terrane_catalog::Record> = Vec::new();
    let Ok((hc, _)) = build_hotcache_with_shards(&empty, 64) else {
        panic!("empty hotcache");
    };
    let Ok(hc_key) = CatalogKey::Hotcache {
        domain: domain.clone(),
        digest: manifest.hotcache_hash,
    }
    .render() else {
        panic!("hc_key");
    };
    let Ok(hc_enc) = hc.encode() else {
        panic!("hc_enc");
    };
    let Ok(m_key) = CatalogKey::Manifest {
        domain: domain.clone(),
        epoch: 1,
        seq: 1,
    }
    .render() else {
        panic!("m_key");
    };
    let Ok(s_key) = CatalogKey::Snapshot {
        domain: domain.clone(),
        epoch: 1,
        seq: 1,
    }
    .render() else {
        panic!("s_key");
    };
    let Ok(t_key) = CatalogKey::Timestamp { domain }.render() else {
        panic!("t_key");
    };
    let Ok(m_enc) = manifest.encode() else {
        panic!("m_enc");
    };
    let Ok(s_enc) = snap.encode() else {
        panic!("s_enc");
    };
    let Ok(t_enc) = ts.encode() else {
        panic!("t_enc");
    };
    let _ = fs.create(&hc_key, Bytes::from(hc_enc)).await;
    let _ = fs.create(&m_key, Bytes::from(m_enc)).await;
    let _ = fs.create(&s_key, Bytes::from(s_enc)).await;
    let _ = fs.create(&t_key, Bytes::from(t_enc)).await;
}

fn all_public_writable_exposures() -> Vec<Exposure> {
    vec![
        make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true),
        make_exposure(
            SurfaceKind::Reapi,
            "heads/surface/reapi",
            Domain::Public,
            true,
        ),
        make_exposure(SurfaceKind::Oci, "heads/surface/oci", Domain::Public, true),
        make_exposure(
            SurfaceKind::Actions,
            "heads/surface/actions",
            Domain::Public,
            true,
        ),
    ]
}

fn default_surface_ref_for_uri(uri: &str) -> &'static str {
    let path = uri.split('?').next().unwrap_or(uri);
    if path == "/reapi/v2/capabilities"
        || path.starts_with("/build.bazel.remote.execution.v2.")
        || path.starts_with("/google.bytestream.ByteStream/")
    {
        "heads/surface/reapi"
    } else if path == "/v2" || path == "/v2/" || path.starts_with("/v2/") {
        "heads/surface/oci"
    } else if path.starts_with("/twirp/github.actions.results.api.v1.CacheService/")
        || path.starts_with("/_terrane/actions-upload/")
        || path.starts_with("/_terrane/actions-download/")
        || path.starts_with("/_apis/artifactcache/")
    {
        "heads/surface/actions"
    } else {
        "heads/surface/nix"
    }
}

#[allow(clippy::too_many_arguments)]
fn make_signed_surface_request_for(
    method: HttpMethod,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    domain: Domain,
    ref_path: &str,
    verb: Verb,
    now: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    let Ok(auth_bytes) = encode_authorization_header(token) else {
        panic!("encode auth header");
    };
    let authz_req = AuthzRequest {
        domain,
        ref_name: Some(ref_path.split('/').map(|s| s.as_bytes().to_vec()).collect()),
        verb,
    };
    let stub_proof = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let envelope = Envelope::of(
        method.as_str().as_bytes(),
        uri.as_bytes(),
        &body,
        &stub_proof,
    );
    let Ok(proof) = sign_proof_ed25519(token, holder_key, &authz_req, &envelope) else {
        panic!("sign surface proof");
    };
    let Ok(proof_hdr) = proof.encode_header() else {
        panic!("encode surface proof");
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let Ok(req) = builder.body(Body::from(body)) else {
        panic!("build surface request");
    };
    req
}

#[allow(clippy::too_many_arguments)]
fn make_signed_surface_request(
    method: HttpMethod,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    verb: Verb,
    now: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    let ref_path = default_surface_ref_for_uri(uri);
    make_signed_surface_request_for(
        method,
        uri,
        content_type,
        body,
        token,
        holder_key,
        Domain::Public,
        ref_path,
        verb,
        now,
        nonce,
    )
}

fn build_test_commit_pack(
    holder_key: &SigningKey,
    token_id: terrane_core::base::Digest,
    now: u64,
    message: &str,
) -> (
    terrane_core::base::Digest,
    terrane_core::base::Digest,
    Vec<u8>,
) {
    let empty_tree = StoredNode::Leaf(Vec::new());
    let Ok(tree_bytes) = encode_node(&empty_tree) else {
        panic!("encode node");
    };
    let tree_id = object_id(Kind::Node, &tree_bytes);

    let unsigned = StoredCommit {
        tree: tree_id,
        parents: Vec::new(),
        author: "tester".to_owned(),
        time: now,
        message: message.to_owned(),
        token: token_id,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let Ok(commit) = sign_commit(&Ed25519StrictScheme, &holder_key.to_bytes(), &unsigned) else {
        panic!("sign commit");
    };
    let Ok(commit_bytes) = encode_commit(&commit) else {
        panic!("encode commit");
    };
    let commit_id = object_id(Kind::Commit, &commit_bytes);

    let bodies = vec![
        PackBody {
            kind: Kind::Node,
            id: tree_id,
            codec: PackCodec::Raw,
            stored: tree_bytes,
        },
        PackBody {
            kind: Kind::Commit,
            id: commit_id,
            codec: PackCodec::Raw,
            stored: commit_bytes,
        },
    ];
    let Some(pack_bytes) = close_pack(bodies) else {
        panic!("close pack");
    };
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    (commit_id, pack_id, pack_bytes)
}

fn issue_public_rw_token_with_writer(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    now: u64,
    writer_id: &[u8],
) -> Token {
    let Some(pattern) = Pattern::parse(b"**") else {
        panic!("pattern");
    };
    let root = RootBlock {
        subject: b"tester".to_vec(),
        grants: vec![Grant {
            domain: Domain::Public,
            pattern,
            verbs: vec![Verb::Read, Verb::Commit],
        }],
        expiry: now + 3600,
        holder: holder_key.verifying_key().to_bytes().to_vec(),
        claims: vec![(b"writer_id".to_vec(), writer_id.to_vec())],
    };
    let Ok(token) = issue_token_ed25519(issuer_key, root) else {
        panic!("issue token");
    };
    token
}

fn issue_public_rw_token(issuer_key: &SigningKey, holder_key: &SigningKey, now: u64) -> Token {
    issue_public_rw_token_with_writer(issuer_key, holder_key, now, b"w1")
}

#[tokio::test]
async fn gateway_store_authz_pack_ref_cas_ranges_and_private_limit() {
    let issuer_key = SigningKey::from_bytes(&[0x11; 32]);
    let holder_key = SigningKey::from_bytes(&[0x22; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();

    let store_record = StoreRecord::new([0x42; 16]);
    let Ok(store_bytes) = store_record.encode() else {
        panic!("encode store record");
    };

    let now = 1_700_000_000u64;
    let snap_sk = SigningKey::from_bytes(&[0x43; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x44; 32]);
    let clock = Arc::new(ManualClock::new(now, now));
    let nonces = Arc::new(CounterNonceSource::new([0xAA; 8], 1));
    let mut config = TerranedConfig::new(store_bytes.clone(), vec![issuer_pub]);
    config.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    config.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
    config.max_pack = 64 * 1024;
    let Ok(service) = TerranedService::new(config, clock, nonces) else {
        panic!("new terraned service");
    };
    seed_genesis_l1_in_service(&service, &[0x42; 16], Domain::Public, &snap_sk, &ts_sk, now).await;
    let app = build_router(service);

    // 1. GET /v1/store returns raw STORE bytes without auth.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/store")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(collected) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(collected.to_bytes().as_ref(), store_bytes.as_slice());

    // 2. Unauthenticated private domain request returns 404 + Cache-Control: private, no-store.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/private/team/catalog/demo/k1")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 2b. Oversized private upload returns CBOR 413 WITH Cache-Control: private, no-store.
    let Ok(big_req) = Request::builder()
        .method(HttpMethod::PUT)
        .uri("/v1/private/team/packs/blake3:0000000000000000000000000000000000000000000000000000000000000000")
        .body(Body::from(vec![0u8; 70 * 1024]))
    else {
        panic!("big req");
    };
    let Ok(resp) = app.clone().oneshot(big_req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/cbor")
    );

    // 3. Upload pack, test ranged GET (206 + Content-Range + Accept-Ranges) + OOB 416 + index content-type.
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "initial");
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pack_id));

    let put_pack_req = make_signed_request(
        HttpMethod::PUT,
        &pack_uri,
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Ranged pack GET -> 206 Partial Content + Content-Range + Accept-Ranges: bytes.
    let mut range_req = make_signed_request(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [10u8; 16],
    );
    range_req.headers_mut().insert(
        header::RANGE,
        header::HeaderValue::from_static("bytes=0-15"),
    );
    let Ok(resp) = app.clone().oneshot(range_req).await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 0-15/{}", pack_bytes.len()).as_str())
    );
    let Ok(partial) = resp.into_body().collect().await else {
        panic!("collect partial");
    };
    assert_eq!(partial.to_bytes().as_ref(), &pack_bytes[..16]);

    // Out-of-bounds range -> 400 Invalid per Terrane.Wire.Gateway.servePackGet.
    let mut oob_req = make_signed_request(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [11u8; 16],
    );
    oob_req.headers_mut().insert(
        header::RANGE,
        header::HeaderValue::from_static("bytes=999999-1000000"),
    );
    let Ok(resp) = app.clone().oneshot(oob_req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Pack index GET -> application/octet-stream.
    let idx_uri = format!("{pack_uri}.idx");
    let idx_req = make_signed_request(
        HttpMethod::GET,
        &idx_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [12u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(idx_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );

    // Append WAL segment seq=1 for writer `w1` via signed POST + If-None-Match: *.
    let entry = WalEntry {
        ns: b"demo".to_vec(),
        key: b"item-1".to_vec(),
        content_id: commit_id,
        metadata: b"meta-v1".to_vec(),
        attested_at: now,
        kind: EntryKind::Live,
    };
    let seg = build_signed_wal_segment(
        &[0x42; 16],
        Domain::Public,
        b"w1",
        1,
        GENESIS_HASH,
        &token,
        &holder_key,
        vec![entry],
    );
    let Ok(seg_bytes) = seg.encode() else {
        panic!("encode wal segment");
    };
    let mut wal_append_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/w1",
        seg_bytes.clone(),
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    wal_append_req
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(wal_append_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Duplicate WAL append at seq=1 must return 412 Conflict.
    let mut dup_append = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/w1",
        seg_bytes,
        &token,
        &holder_key,
        now,
        [3u8; 16],
    );
    dup_append
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(dup_append).await;
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

    // Signed GET /v1/public/wal/w1 returns next_seq = 2 and expected_prev_wal_hash = segment_hash(&seg).
    let wal_head_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/wal/w1",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [14u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(wal_head_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(head_body) = resp.into_body().collect().await else {
        panic!("collect wal head");
    };
    let Ok((next_seq, expected_prev)) = decode_wal_head(&head_body.to_bytes()) else {
        panic!("decode wal head");
    };
    assert_eq!(next_seq, 2);
    assert_eq!(expected_prev, segment_hash(&seg).unwrap_or(GENESIS_HASH));

    // Signed GET /v1/public/catalog/demo/item-1 returns 200 with CatalogRow pointing to commit_id.
    let cat_get_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo/item-1",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [4u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(cat_get_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect catalog row");
    };
    let Ok(row) = decode_catalog_row(&body.to_bytes()) else {
        panic!("decode catalog row");
    };
    assert_eq!(row.key, b"item-1");
    assert_eq!(row.content_id, commit_id);
    assert_eq!(row.metadata, b"meta-v1");
}

#[tokio::test]
async fn fs_store_persistence_across_restart_and_live_http_gateway_client() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0x31; 32]);
    let holder_key = SigningKey::from_bytes(&[0x32; 32]);
    let snap_sk = SigningKey::from_bytes(&[0x33; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x34; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();

    let now = SystemClock.realtime_secs();
    let initial_record = StoreRecord::new([0x99; 16]);
    let Ok(initial_store_bytes) = initial_record.encode() else {
        panic!("encode store record");
    };
    seed_genesis_l1_in_fs(
        tmp.path(),
        &[0x99; 16],
        Domain::Public,
        &snap_sk,
        &ts_sk,
        now,
    )
    .await;

    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "persisted");

    // --- Instance 1: live TCP server backed by FsStore + real HttpGatewayClient ---
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("open fs store");
        };
        let nonces = Arc::new(CounterNonceSource::new([0x10; 8], 1));
        let Ok(typed) = TypedStore::open_create_only(
            DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
            "",
            nonces.as_ref(),
        )
        .await
        else {
            panic!("probe fs store");
        };
        let clock = Arc::new(ManualClock::new(now, now));
        let mut cfg = TerranedConfig::new(initial_store_bytes.clone(), vec![issuer_pub.clone()]);
        cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
        cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
        let Ok(svc) = TerranedService::open(cfg, typed, clock.clone(), nonces.clone()).await else {
            panic!("open terraned instance 1");
        };
        let app = build_router(svc);
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let Ok(base_url) = Url::parse(&format!("http://{addr}")) else {
            panic!("url");
        };
        let client_nonces = Arc::new(CounterNonceSource::new([0x20; 8], 1));
        let Ok(client) = HttpGatewayClient::with_client_builder(
            reqwest::Client::builder().no_proxy(),
            base_url,
            token.clone(),
            holder_key.clone(),
            clock,
            client_nonces,
            3,
        ) else {
            panic!("build client");
        };

        let (rec, _) = match client.get_store().await {
            Ok(v) => v,
            Err(err) => panic!("get_store failed: {err}"),
        };
        assert_eq!(rec.uuid, [0x99; 16]);

        let Ok(put_pack_res) = client
            .put_pack(&Domain::Public, pack_id, Bytes::from(pack_bytes.clone()))
            .await
        else {
            panic!("put_pack");
        };
        assert!(matches!(put_pack_res, PackPutOutcome::Stored { .. }));

        let Ok((next_seq, prev_hash, _)) = client.get_wal_head(&Domain::Public, b"w1").await else {
            panic!("get_wal_head");
        };
        assert_eq!(next_seq, 1);
        assert_eq!(prev_hash, GENESIS_HASH);

        let seg = build_signed_wal_segment(
            &[0x99; 16],
            Domain::Public,
            b"w1",
            1,
            GENESIS_HASH,
            &token,
            &holder_key,
            vec![WalEntry {
                ns: b"demo".to_vec(),
                key: b"persisted-key".to_vec(),
                content_id: commit_id,
                metadata: b"persisted-meta".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            }],
        );
        let Ok(seg_bytes) = seg.encode() else {
            panic!("encode seg");
        };
        let Ok(append_res) = client
            .append_wal(&Domain::Public, b"w1", Bytes::from(seg_bytes))
            .await
        else {
            panic!("append_wal");
        };
        assert!(matches!(append_res, WalAppendOutcome::Created { .. }));

        server_task.abort();
    }

    // --- Instance 2: fresh TerranedService::open on the SAME FsStore directory ---
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("reopen fs store");
        };
        let nonces = Arc::new(CounterNonceSource::new([0x30; 8], 1));
        let Ok(typed) = TypedStore::open_create_only(
            DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
            "",
            nonces.as_ref(),
        )
        .await
        else {
            panic!("probe reopened fs store");
        };
        let clock = Arc::new(ManualClock::new(now + 10, now + 10));
        // Pass a DIFFERENT dummy store UUID; open() must load the persisted [0x99; 16] STORE record!
        let dummy_record = StoreRecord::new([0x11; 16]);
        let Ok(dummy_bytes) = dummy_record.encode() else {
            panic!("encode dummy");
        };
        let mut cfg = TerranedConfig::new(dummy_bytes, vec![issuer_pub]);
        cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
        cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
        let Ok(svc) = TerranedService::open(cfg, typed, clock.clone(), nonces).await else {
            panic!("open terraned instance 2");
        };
        assert_eq!(svc.store_info(), initial_store_bytes.as_slice());

        let app = build_router(svc);
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind 2");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr 2");
        };
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let Ok(base_url) = Url::parse(&format!("http://{addr}")) else {
            panic!("url 2");
        };
        let client_nonces = Arc::new(CounterNonceSource::new([0x40; 8], 1));
        let Ok(client) = HttpGatewayClient::with_client_builder(
            reqwest::Client::builder().no_proxy(),
            base_url,
            token,
            holder_key,
            clock,
            client_nonces,
            3,
        ) else {
            panic!("build client 2");
        };

        let Ok((rec, _)) = client.get_store().await else {
            panic!("get_store after restart");
        };
        assert_eq!(rec.uuid, [0x99; 16]);

        let Ok((next_seq, _, _)) = client.get_wal_head(&Domain::Public, b"w1").await else {
            panic!("get_wal_head after restart");
        };
        assert_eq!(next_seq, 2);

        let Ok(Some((row, _))) = client
            .catalog_get(&Domain::Public, b"demo", b"persisted-key", None)
            .await
        else {
            panic!("catalog_get after restart");
        };
        assert_eq!(row.content_id, commit_id);
        assert_eq!(row.metadata, b"persisted-meta");

        let Ok((rows, _, _)) = client
            .catalog_scan(&Domain::Public, b"demo", b"persisted", 10, None, None)
            .await
        else {
            panic!("catalog_scan after restart");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, b"persisted-key");

        let Ok(idx) = client.get_index(&Domain::Public, pack_id).await else {
            panic!("get_index after restart");
        };
        assert!(idx.is_some());

        server_task.abort();
    }
}

#[tokio::test]
async fn authenticated_nix_zstd_and_xz_surfaces_and_tls_loader() {
    let issuer_key = SigningKey::from_bytes(&[0x51; 32]);
    let holder_key = SigningKey::from_bytes(&[0x52; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_001_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = StoreRecord::new([0x55; 16]).encode() else {
        panic!("store encode");
    };
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Nix,
        "heads/surface/nix",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x55; 8], 1)),
    ) else {
        panic!("new nix service");
    };
    let app = build_router(service);

    // 1. GET /nix-cache-info returns text/x-nix-cache-info.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/nix-cache-info")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/x-nix-cache-info")
    );

    // 2. Build a real NAR and compress with both zstd and xz.
    let lit = Lit::Dir(vec![(
        b"bin".to_vec(),
        Lit::Dir(vec![(
            b"tool".to_vec(),
            Lit::File {
                executable: true,
                contents: b"#!/bin/sh\necho ok\n".to_vec(),
            },
        )]),
    )]);
    let raw_nar = nar::encode(&lit);
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar))).unwrap_or_default();

    let Ok(zst_bytes) = zstd::stream::encode_all(raw_nar.as_slice(), 3) else {
        panic!("zstd encode");
    };
    let zst_hash = String::from_utf8(base32::encode(&sha256_hash(&zst_bytes))).unwrap_or_default();

    let mut xz_bytes = Vec::new();
    let mut cursor = Cursor::new(raw_nar.as_slice());
    assert!(lzma_rs::xz_compress(&mut cursor, &mut xz_bytes).is_ok());
    let xz_hash = String::from_utf8(base32::encode(&sha256_hash(&xz_bytes))).unwrap_or_default();

    // Unauthenticated PUT /nar/... must be rejected 401!
    let Ok(unauth_put) = Request::builder()
        .method(HttpMethod::PUT)
        .uri(format!("/nar/{zst_hash}.nar.zst"))
        .body(Body::from(zst_bytes.clone()))
    else {
        panic!("unauth");
    };
    let Ok(resp) = app.clone().oneshot(unauth_put).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Authenticated PUT .nar.xz + narinfo.
    let put_xz = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/nar/{xz_hash}.nar.xz"),
        None,
        xz_bytes.clone(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [61u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_xz).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let store_hash = "7rjj86a15146cq1d3qy068lml7n7ykzm";
    let narinfo_xz = format!(
        "StorePath: /nix/store/{store_hash}-xztool-1.0\n\
         URL: nar/{xz_hash}.nar.xz\n\
         Compression: xz\n\
         FileHash: sha256:{xz_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        xz_bytes.len(),
        raw_nar.len(),
    );
    let put_info = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/{store_hash}.narinfo"),
        None,
        narinfo_xz.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [62u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_info).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // HEAD /nar/<nar_hash>.nar emits Content-Length matching raw_nar.len().
    let Ok(head_req) = Request::builder()
        .method(HttpMethod::HEAD)
        .uri(format!("/nar/{nar_hash}.nar"))
        .body(Body::empty())
    else {
        panic!("head");
    };
    let Ok(resp) = app.clone().oneshot(head_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(raw_nar.len().to_string().as_str())
    );

    // Also upload .nar.zst (verifying zstd path works too).
    let put_zst = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/nar/{zst_hash}.nar.zst"),
        None,
        zst_bytes,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [63u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_zst).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify load_tls_acceptor works with a real PEM self-signed certificate.
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let Ok(cert) = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]) else {
        panic!("rcgen");
    };
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    assert!(std::fs::write(&cert_path, cert.cert.pem()).is_ok());
    assert!(std::fs::write(&key_path, cert.signing_key.serialize_pem()).is_ok());
    assert!(load_tls_acceptor(&cert_path, &key_path).is_ok());
}

#[tokio::test]
async fn reapi_v2_grpc_full_round_trip() {
    let issuer_key = SigningKey::from_bytes(&[0x61; 32]);
    let holder_key = SigningKey::from_bytes(&[0x62; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_002_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = StoreRecord::new([0x66; 16]).encode() else {
        panic!("store encode");
    };
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Reapi,
        "heads/surface/reapi",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x66; 8], 1)),
    ) else {
        panic!("new reapi service");
    };
    let app = build_router(service);

    // 1. GetCapabilities (public read allowed).
    let caps_body = encode_grpc_frame(&GetCapabilitiesRequest {
        instance_name: String::new(),
    });
    let Ok(req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.Capabilities/GetCapabilities")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(caps_body))
    else {
        panic!("caps req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (grpc_status, raw) = grpc_status_and_body(resp).await;
    assert_eq!(grpc_status.as_deref(), Some("0"));
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("decode frames");
    };
    let Ok(caps) = ServerCapabilities::decode(frames[0]) else {
        panic!("decode ServerCapabilities");
    };
    assert!(caps.cache_capabilities.is_some());

    // 2. BatchUpdateBlobs (requires Commit auth).
    let blob_data = b"compiled-object-file".to_vec();
    let blob_d = reapi_digest_of(DigestAlg::Sha256, &blob_data);
    let proto_d = ProtoDigest::from_blob(&blob_d);

    let update_req = BatchUpdateBlobsRequest {
        instance_name: String::new(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(proto_d.clone()),
            data: blob_data.clone(),
            compressor: COMPRESSOR_IDENTITY,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let update_body = encode_grpc_frame(&update_req);

    // Unauthenticated BatchUpdateBlobs returns grpc-status: 16 (UNAUTHENTICATED).
    let Ok(unauth_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(update_body.clone()))
    else {
        panic!("unauth reapi");
    };
    let Ok(resp) = app.clone().oneshot(unauth_req).await;
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("16"));

    // Authenticated BatchUpdateBlobs succeeds.
    let signed_update = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        update_body,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [71u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(signed_update).await;
    let (grpc_status, raw) = grpc_status_and_body(resp).await;
    assert_eq!(grpc_status.as_deref(), Some("0"));
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(update_resp) = BatchUpdateBlobsResponse::decode(frames[0]) else {
        panic!("decode BatchUpdateBlobsResponse");
    };
    assert_eq!(update_resp.responses.len(), 1);
    assert_eq!(
        update_resp.responses[0].status.as_ref().map(|s| s.code),
        Some(0)
    );

    // 3. FindMissingBlobs reports absent blob only.
    let absent_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"missing"));
    let fmb_body = encode_grpc_frame(&FindMissingBlobsRequest {
        instance_name: String::new(),
        blob_digests: vec![proto_d.clone(), absent_d.clone()],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(fmb_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(fmb_body))
    else {
        panic!("fmb");
    };
    let Ok(resp) = app.clone().oneshot(fmb_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(fmb_resp) = FindMissingBlobsResponse::decode(frames[0]) else {
        panic!("decode fmb");
    };
    assert_eq!(fmb_resp.missing_blob_digests, vec![absent_d]);

    // 4. BatchReadBlobs returns uploaded bytes.
    let brb_body = encode_grpc_frame(&BatchReadBlobsRequest {
        instance_name: String::new(),
        digests: vec![proto_d.clone()],
        acceptable_compressors: vec![COMPRESSOR_IDENTITY],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(brb_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(brb_body))
    else {
        panic!("brb");
    };
    let Ok(resp) = app.clone().oneshot(brb_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(brb_resp) = BatchReadBlobsResponse::decode(frames[0]) else {
        panic!("decode brb");
    };
    assert_eq!(brb_resp.responses[0].data, blob_data);

    // 5. UpdateActionResult + GetActionResult (verified output exists in CAS).
    let action_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"action-1"));
    let ar = ActionResult {
        output_files: vec![OutputFile {
            path: "out.o".to_owned(),
            digest: Some(proto_d),
            is_executable: false,
            contents: Vec::new(),
            ..Default::default()
        }],
        output_directories: Vec::new(),
        exit_code: 0,
        stdout_raw: b"ok".to_vec(),
        stdout_digest: None,
        stderr_raw: Vec::new(),
        stderr_digest: None,
        ..Default::default()
    };
    let uar_body = encode_grpc_frame(&UpdateActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d.clone()),
        action_result: Some(ar.clone()),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let signed_uar = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        Some("application/grpc"),
        uar_body,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [72u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(signed_uar).await;
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    let gar_body = encode_grpc_frame(&GetActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(gar_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(gar_body))
    else {
        panic!("gar");
    };
    let Ok(resp) = app.clone().oneshot(gar_req).await;
    let (grpc_status, raw) = grpc_status_and_body(resp).await;
    assert_eq!(grpc_status.as_deref(), Some("0"));
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(got_ar) = ActionResult::decode(frames[0]) else {
        panic!("decode ActionResult");
    };
    assert_eq!(got_ar, ar);
}

#[tokio::test]
async fn oci_v1_1_uploads_mount_fallback_manifests_index_referrers_and_tag_delete() {
    let issuer_key = SigningKey::from_bytes(&[0x71; 32]);
    let holder_key = SigningKey::from_bytes(&[0x72; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_003_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = StoreRecord::new([0x77; 16]).encode() else {
        panic!("store encode");
    };
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Oci,
        "heads/surface/oci",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x77; 8], 1)),
    ) else {
        panic!("new oci service");
    };
    let app = build_router(service);

    // 1. Cross-repo mount miss returns 202 Accepted with Location upload session!
    let blob = b"hello oci layer bytes".to_vec();
    let blob_digest = String::from_utf8(OciNames::digest_of(&blob)).unwrap_or_default();
    let mount_uri = format!("/v2/org/app/blobs/uploads/?mount={blob_digest}&from=org/base");
    let mount_req = make_signed_surface_request(
        HttpMethod::POST,
        &mount_uri,
        None,
        Vec::new(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [81u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(mount_req).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let Some(upload_loc) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        panic!("expected Location on 202 fallback");
    };

    // 2. Chunked PATCH + finalizing PUT on the fallback upload session.
    let patch_req = make_signed_surface_request(
        HttpMethod::PATCH,
        &upload_loc,
        Some("application/octet-stream"),
        blob[..10].to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [82u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(patch_req).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let put_uri = format!("{upload_loc}?digest={blob_digest}");
    let put_req = make_signed_surface_request(
        HttpMethod::PUT,
        &put_uri,
        Some("application/octet-stream"),
        blob[10..].to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [83u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(
        resp.headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok()),
        Some(blob_digest.as_str())
    );

    // 3. GET /v2/org/app/blobs/<sha256:...> returns the exact blob.
    let Ok(get_blob) = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/org/app/blobs/{blob_digest}"))
        .body(Body::empty())
    else {
        panic!("get blob");
    };
    let Ok(resp) = app.clone().oneshot(get_blob).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(got_blob) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(got_blob.to_bytes().as_ref(), blob.as_slice());

    // 4. PUT child image manifest under tag v1.
    let manifest_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{blob_digest}","size":{}}},"layers":[{{"digest":"{blob_digest}","size":{}}}]}}"#,
        blob.len(),
        blob.len()
    );
    let manifest_digest =
        String::from_utf8(OciNames::digest_of(manifest_json.as_bytes())).unwrap_or_default();
    let put_manifest = make_signed_surface_request(
        HttpMethod::PUT,
        "/v2/org/app/manifests/v1",
        Some("application/vnd.oci.image.manifest.v1+json"),
        manifest_json.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [84u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_manifest).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 5. PUT referrer artifact manifest pointing `subject` to child manifest.
    let ref_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{blob_digest}","size":{}}},"layers":[],"subject":{{"digest":"{manifest_digest}","size":100}}}}"#,
        blob.len()
    );
    let ref_digest =
        String::from_utf8(OciNames::digest_of(ref_manifest.as_bytes())).unwrap_or_default();
    let put_ref = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/v2/org/app/manifests/{ref_digest}"),
        Some("application/vnd.oci.image.manifest.v1+json"),
        ref_manifest.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [85u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_ref).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 6. PUT OCI Image Index referencing child manifest under tag latest.
    let index_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"{manifest_digest}","size":100}}]}}"#
    );
    let put_idx = make_signed_surface_request(
        HttpMethod::PUT,
        "/v2/org/app/manifests/latest",
        Some("application/vnd.oci.image.index.v1+json"),
        index_json.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [86u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_idx).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 7. GET /v2/org/app/referrers/<manifest_digest> returns referrer descriptor.
    let Ok(ref_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/org/app/referrers/{manifest_digest}"))
        .body(Body::empty())
    else {
        panic!("referrers");
    };
    let Ok(resp) = app.clone().oneshot(ref_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(
        parsed["manifests"][0]["digest"].as_str(),
        Some(ref_digest.as_str())
    );

    // 8. DELETE tag v1 leaves manifest intact and removes tag from tags/list.
    let del_tag = make_signed_surface_request(
        HttpMethod::DELETE,
        "/v2/org/app/manifests/v1",
        None,
        Vec::new(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [87u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(del_tag).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let Ok(tags_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v2/org/app/tags/list")
        .body(Body::empty())
    else {
        panic!("tags");
    };
    let Ok(resp) = app.clone().oneshot(tags_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(parsed["tags"], serde_json::json!(["latest"]));
}

#[tokio::test]
async fn actions_cache_v2_twirp_out_of_order_blockblob_and_download() {
    let issuer_key = SigningKey::from_bytes(&[0x81; 32]);
    let holder_key = SigningKey::from_bytes(&[0x82; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_004_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = StoreRecord::new([0x88; 16]).encode() else {
        panic!("store encode");
    };
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Actions,
        "heads/surface/actions",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x88; 8], 1)),
    ) else {
        panic!("new actions service");
    };
    let app = build_router(service);

    let version = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key = "cargo-linux-x86_64-v1";

    // 1. Twirp CreateCacheEntry.
    let create_payload = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
    }))
    .unwrap_or_default();
    let create_req = make_signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        Some("application/json"),
        create_payload,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [91u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(create_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(create_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(create_json["ok"].as_bool(), Some(true));
    let Some(upload_url) = create_json["signed_upload_url"].as_str() else {
        panic!("signed_upload_url");
    };

    // 2. Stage blocks OUT OF ORDER (block 2 before block 1).
    let put_b2 = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=block&blockid=YmxvY2sy"),
        None,
        b"-second-part".to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [92u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_b2).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let put_b1 = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=block&blockid=YmxvY2sx"),
        None,
        b"first-part".to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [93u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_b1).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 3. Commit XML BlockList in [block1, block2] order.
    let xml = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList><Latest>YmxvY2sx</Latest><Latest>YmxvY2sy</Latest></BlockList>".to_vec();
    let put_list = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=blocklist"),
        Some("application/xml"),
        xml,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [94u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_list).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 4. Twirp FinalizeCacheEntryUpload.
    let fin_payload = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
        "size_bytes": 22,
    }))
    .unwrap_or_default();
    let fin_req = make_signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
        Some("application/json"),
        fin_payload,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [95u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(fin_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(fin_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(fin_json["ok"].as_bool(), Some(true));

    // 5. Twirp GetCacheEntryDownloadURL with prefix restore_key (public read allowed).
    let get_payload = serde_json::to_vec(&serde_json::json!({
        "key": "cargo-linux-x86_64-v2",
        "restore_keys": ["cargo-linux-"],
        "version": version,
    }))
    .unwrap_or_default();
    let Ok(get_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(get_payload))
    else {
        panic!("get url req");
    };
    let Ok(resp) = app.clone().oneshot(get_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(dl_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(dl_json["ok"].as_bool(), Some(true));
    assert_eq!(dl_json["matched_key"].as_str(), Some(key));
    let Some(dl_url) = dl_json["signed_download_url"].as_str() else {
        panic!("signed_download_url");
    };

    // 6. Download assembled archive and verify exact block ordering.
    let Ok(dl_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri(dl_url)
        .body(Body::empty())
    else {
        panic!("dl req");
    };
    let Ok(resp) = app.clone().oneshot(dl_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(archive) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(archive.to_bytes().as_ref(), b"first-part-second-part");
}

async fn open_fs_service(
    dir: &std::path::Path,
    store_bytes: Vec<u8>,
    issuer_pub: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    now: u64,
    nonce_prefix: [u8; 8],
) -> TerranedService {
    let Ok(fs) = FsStore::open(dir) else {
        panic!("open fs store");
    };
    let nonces = Arc::new(CounterNonceSource::new(nonce_prefix, 1));
    let Ok(typed) = TypedStore::open_create_only(
        DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
        "",
        nonces.as_ref(),
    )
    .await
    else {
        panic!("probe fs store");
    };
    // Write a real CBOR TokenBundle to disk so `Exposure.token_file` loading is exercised end-to-end.
    let bundle_path = dir.join("surface-exposure-token.cbor");
    let Ok(bundle_bytes) = make_token_bundle(token, holder_key).encode() else {
        panic!("encode surface TokenBundle");
    };
    if let Err(err) = std::fs::write(&bundle_path, bundle_bytes) {
        panic!("write surface TokenBundle: {err}");
    }
    let bundle_path_str = bundle_path.to_string_lossy().into_owned();
    let clock = Arc::new(ManualClock::new(now, now));
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    let snap_sk = SigningKey::from_bytes(&[0x7A; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x7B; 32]);
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
    let catalog_id = cfg.catalog_id();
    seed_genesis_l1_in_fs(dir, &catalog_id, Domain::Public, &snap_sk, &ts_sk, now).await;
    cfg.exposures = vec![
        make_exposure_with_token(
            SurfaceKind::Nix,
            "heads/surface/nix",
            Domain::Public,
            true,
            &bundle_path_str,
        ),
        make_exposure_with_token(
            SurfaceKind::Reapi,
            "heads/surface/reapi",
            Domain::Public,
            true,
            &bundle_path_str,
        ),
        make_exposure_with_token(
            SurfaceKind::Oci,
            "heads/surface/oci",
            Domain::Public,
            true,
            &bundle_path_str,
        ),
        make_exposure_with_token(
            SurfaceKind::Actions,
            "heads/surface/actions",
            Domain::Public,
            true,
            &bundle_path_str,
        ),
    ];
    match TerranedService::open(cfg, typed, clock, nonces).await {
        Ok(svc) => svc,
        Err(err) => panic!("open terraned service: {err}"),
    }
}

#[tokio::test]
async fn all_four_surfaces_persist_across_fs_store_restart() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0xA1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xA2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(store_bytes) = StoreRecord::new([0xA0; 16]).encode() else {
        panic!("encode store record");
    };

    // Prepare Nix NAR + narinfo fixtures.
    let lit = Lit::Dir(vec![(
        b"bin".to_vec(),
        Lit::Dir(vec![(
            b"persisted-tool".to_vec(),
            Lit::File {
                executable: true,
                contents: b"#!/bin/sh\necho persisted\n".to_vec(),
            },
        )]),
    )]);
    let raw_nar = nar::encode(&lit);
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar))).unwrap_or_default();
    let Ok(zst_nar) = zstd::stream::encode_all(raw_nar.as_slice(), 3) else {
        panic!("zstd encode");
    };
    let zst_hash = String::from_utf8(base32::encode(&sha256_hash(&zst_nar))).unwrap_or_default();
    let store_hash = "9rjj86a15146cq1d3qy068lml7n7ykzm";
    let narinfo_text = format!(
        "StorePath: /nix/store/{store_hash}-persisted-1.0\n\
         URL: nar/{zst_hash}.nar.zst\n\
         Compression: zstd\n\
         FileHash: sha256:{zst_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        zst_nar.len(),
        raw_nar.len(),
    );

    // Prepare REAPI fixtures.
    let reapi_blob = b"persisted-reapi-artifact-bytes".to_vec();
    let reapi_blob_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &reapi_blob));
    let reapi_action_d =
        ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"act-persist"));
    let reapi_ar = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/out".to_owned(),
            digest: Some(reapi_blob_d.clone()),
            is_executable: true,
            contents: Vec::new(),
            ..Default::default()
        }],
        output_directories: Vec::new(),
        exit_code: 0,
        stdout_raw: b"built".to_vec(),
        stdout_digest: None,
        stderr_raw: Vec::new(),
        stderr_digest: None,
        ..Default::default()
    };

    // Prepare OCI fixtures.
    let oci_blob = b"persisted-oci-layer-payload".to_vec();
    let oci_blob_digest = String::from_utf8(OciNames::digest_of(&oci_blob)).unwrap_or_default();
    let oci_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{oci_blob_digest}","size":{}}},"layers":[{{"digest":"{oci_blob_digest}","size":{}}}]}}"#,
        oci_blob.len(),
        oci_blob.len()
    );

    // Prepare Actions Cache v2 fixtures.
    let actions_version = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let actions_key = "cargo-persist-v1";
    let actions_payload = b"persisted-actions-cache-archive".to_vec();

    // --- Instance 1: write to all four protocol surfaces ---
    {
        let svc1 = open_fs_service(
            tmp.path(),
            store_bytes.clone(),
            issuer_pub.clone(),
            &token,
            &holder_key,
            now,
            [0xA1; 8],
        )
        .await;
        let app1 = build_router(svc1);

        // 1. Nix upload (.nar.zst + .narinfo)
        let put_nar = make_signed_surface_request(
            HttpMethod::PUT,
            &format!("/nar/{zst_hash}.nar.zst"),
            None,
            zst_nar,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [1u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(put_nar).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let put_narinfo = make_signed_surface_request(
            HttpMethod::PUT,
            &format!("/{store_hash}.narinfo"),
            None,
            narinfo_text.as_bytes().to_vec(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [2u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(put_narinfo).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. REAPI upload (BatchUpdateBlobs + UpdateActionResult)
        let update_body = encode_grpc_frame(&BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![BatchUpdateBlobsRequestEntry {
                digest: Some(reapi_blob_d.clone()),
                data: reapi_blob.clone(),
                compressor: COMPRESSOR_IDENTITY,
            }],
            digest_function: DIGEST_FUNCTION_SHA256,
        });
        let req = make_signed_surface_request(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            update_body,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [3u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(req).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let uar_body = encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(reapi_action_d.clone()),
            action_result: Some(reapi_ar.clone()),
            digest_function: DIGEST_FUNCTION_SHA256,
        });
        let req = make_signed_surface_request(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            Some("application/grpc"),
            uar_body,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [4u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(req).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // 3. OCI upload (monolithic blob + tagged manifest)
        let put_blob = make_signed_surface_request(
            HttpMethod::POST,
            &format!("/v2/org/app/blobs/uploads/?digest={oci_blob_digest}"),
            Some("application/octet-stream"),
            oci_blob.clone(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [5u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(put_blob).await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let put_manifest = make_signed_surface_request(
            HttpMethod::PUT,
            "/v2/org/app/manifests/v1",
            Some("application/vnd.oci.image.manifest.v1+json"),
            oci_manifest.as_bytes().to_vec(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [6u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(put_manifest).await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        // 4. Actions Cache v2 upload (Create -> PUT -> Finalize)
        let create_body = serde_json::to_vec(&serde_json::json!({
            "key": actions_key,
            "version": actions_version,
        }))
        .unwrap_or_default();
        let create_req = make_signed_surface_request(
            HttpMethod::POST,
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
            Some("application/json"),
            create_body,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [7u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(create_req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect create");
        };
        let Ok(create_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
            panic!("json");
        };
        let Some(upload_url) = create_json["signed_upload_url"].as_str() else {
            panic!("signed_upload_url");
        };

        let put_single = make_signed_surface_request(
            HttpMethod::PUT,
            upload_url,
            None,
            actions_payload.clone(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [8u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(put_single).await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let fin_body = serde_json::to_vec(&serde_json::json!({
            "key": actions_key,
            "version": actions_version,
            "size_bytes": actions_payload.len(),
        }))
        .unwrap_or_default();
        let fin_req = make_signed_surface_request(
            HttpMethod::POST,
            "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
            Some("application/json"),
            fin_body,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [9u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(fin_req).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Verify all 4 surface namespaces are visible via the native /v1 catalog gateway API.
        for (idx, cat_scan_uri) in [
            "/v1/public/catalog/nix?prefix=&n=100",
            "/v1/public/catalog/reapi-ac?prefix=&n=100",
            "/v1/public/catalog/oci?prefix=&n=100",
            "/v1/public/catalog/actions?prefix=&n=100",
        ]
        .iter()
        .enumerate()
        {
            let get_scan = make_signed_request(
                HttpMethod::GET,
                cat_scan_uri,
                Vec::new(),
                &token,
                &holder_key,
                now,
                [20 + idx as u8; 16],
            );
            let Ok(resp) = app1.clone().oneshot(get_scan).await;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "expected catalog scan {cat_scan_uri}"
            );
            let Ok(body) = resp.into_body().collect().await else {
                panic!("collect scan {cat_scan_uri}");
            };
            let Ok((rows, _)) = decode_catalog_scan(&body.to_bytes()) else {
                panic!("decode scan {cat_scan_uri}");
            };
            assert!(
                !rows.is_empty(),
                "expected non-empty catalog scan for {cat_scan_uri}"
            );
        }
    }

    // --- Instance 2: fresh TerranedService::open on the SAME FsStore ---
    {
        let svc2 = open_fs_service(
            tmp.path(),
            store_bytes,
            issuer_pub,
            &token,
            &holder_key,
            now + 60,
            [0xA2; 8],
        )
        .await;
        let app2 = build_router(svc2);

        // 1. Verify Nix narinfo, HEAD /nar/<hash>.nar (restored NarHashIndex), and GET /nar/<hash>.nar.
        let Ok(req) = Request::builder()
            .method(HttpMethod::GET)
            .uri(format!("/{store_hash}.narinfo"))
            .body(Body::empty())
        else {
            panic!("nix narinfo req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect narinfo");
        };
        let served_narinfo = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        assert!(
            served_narinfo.contains(&format!(
                "StorePath: /nix/store/{store_hash}-persisted-1.0\n"
            )),
            "{served_narinfo}"
        );
        assert!(
            served_narinfo.contains(&format!("NarHash: sha256:{nar_hash}\n")),
            "{served_narinfo}"
        );
        assert!(
            served_narinfo.contains(&format!("NarSize: {}\n", raw_nar.len())),
            "{served_narinfo}"
        );

        let Ok(req) = Request::builder()
            .method(HttpMethod::HEAD)
            .uri(format!("/nar/{nar_hash}.nar"))
            .body(Body::empty())
        else {
            panic!("nix head nar req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(raw_nar.len().to_string().as_str())
        );

        let Ok(req) = Request::builder()
            .method(HttpMethod::GET)
            .uri(format!("/nar/{nar_hash}.nar"))
            .body(Body::empty())
        else {
            panic!("nix get nar req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect nar");
        };
        assert_eq!(body.to_bytes().as_ref(), raw_nar.as_slice());

        // 2. Verify REAPI CAS blob + ActionResult survive restart.
        let brb_body = encode_grpc_frame(&BatchReadBlobsRequest {
            instance_name: String::new(),
            digests: vec![reapi_blob_d.clone()],
            acceptable_compressors: vec![COMPRESSOR_IDENTITY],
            digest_function: DIGEST_FUNCTION_SHA256,
        });
        let Ok(req) = Request::builder()
            .method(HttpMethod::POST)
            .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(brb_body))
        else {
            panic!("reapi brb req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect brb");
        };
        let raw = body.to_bytes();
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames");
        };
        let Ok(brb) = BatchReadBlobsResponse::decode(frames[0]) else {
            panic!("decode brb");
        };
        assert_eq!(brb.responses[0].data, reapi_blob);

        let gar_body = encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(reapi_action_d),
            inline_stdout: false,
            inline_stderr: false,
            inline_output_files: Vec::new(),
            digest_function: DIGEST_FUNCTION_SHA256,
        });
        let Ok(req) = Request::builder()
            .method(HttpMethod::POST)
            .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(gar_body))
        else {
            panic!("reapi gar req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames");
        };
        let Ok(got_ar) = ActionResult::decode(frames[0]) else {
            panic!("decode ar");
        };
        assert_eq!(got_ar, reapi_ar);

        // 3. Verify OCI blob, manifest, and tag listing survive restart.
        let Ok(req) = Request::builder()
            .method(HttpMethod::GET)
            .uri(format!("/v2/org/app/blobs/{oci_blob_digest}"))
            .body(Body::empty())
        else {
            panic!("oci blob req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect oci blob");
        };
        assert_eq!(body.to_bytes().as_ref(), oci_blob.as_slice());

        let Ok(req) = Request::builder()
            .method(HttpMethod::GET)
            .uri("/v2/org/app/manifests/v1")
            .body(Body::empty())
        else {
            panic!("oci manifest req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect oci manifest");
        };
        assert_eq!(body.to_bytes().as_ref(), oci_manifest.as_bytes());

        // 4. Verify Actions Cache v2 lookup + archive download survive restart.
        let lookup_body = serde_json::to_vec(&serde_json::json!({
            "key": actions_key,
            "restore_keys": [],
            "version": actions_version,
        }))
        .unwrap_or_default();
        let Ok(req) = Request::builder()
            .method(HttpMethod::POST)
            .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(lookup_body))
        else {
            panic!("actions lookup req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect actions lookup");
        };
        let Ok(dl_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
            panic!("json");
        };
        assert_eq!(dl_json["ok"].as_bool(), Some(true));
        let Some(dl_url) = dl_json["signed_download_url"].as_str() else {
            panic!("signed_download_url");
        };
        let Ok(req) = Request::builder()
            .method(HttpMethod::GET)
            .uri(dl_url)
            .body(Body::empty())
        else {
            panic!("actions dl req");
        };
        let Ok(resp) = app2.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect actions dl");
        };
        assert_eq!(body.to_bytes().as_ref(), actions_payload.as_slice());
    }
}

#[tokio::test]
async fn multi_replica_refresh_from_store_propagates_writes_and_preserves_replay_cache() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0xB1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xB2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let Ok(store_bytes) = StoreRecord::new([0xB0; 16]).encode() else {
        panic!("store encode");
    };

    let replica_a = open_fs_service(
        tmp.path(),
        store_bytes.clone(),
        issuer_pub.clone(),
        &token,
        &holder_key,
        now,
        [0xB1; 8],
    )
    .await;
    let replica_b = open_fs_service(
        tmp.path(),
        store_bytes,
        issuer_pub,
        &token,
        &holder_key,
        now,
        [0xB2; 8],
    )
    .await;
    let app_a = build_router(replica_a);
    let app_b = build_router(replica_b.clone());

    // Record a signed request nonce in Replica B's replay cache before refresh.
    let replay_nonce = [0xEEu8; 16];
    let probe_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo?prefix=&n=100",
        Vec::new(),
        &token,
        &holder_key,
        now,
        replay_nonce,
    );
    let Ok(resp) = app_b.clone().oneshot(probe_req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Write a pack + WAL segment through Replica A.
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "from-replica-a");
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pack_id));
    let put_pack = make_signed_request(
        HttpMethod::PUT,
        &pack_uri,
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app_a.clone().oneshot(put_pack).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let seg = build_signed_wal_segment(
        &[0xB0; 16],
        Domain::Public,
        b"w1",
        1,
        GENESIS_HASH,
        &token,
        &holder_key,
        vec![WalEntry {
            ns: b"demo".to_vec(),
            key: b"replica-sync".to_vec(),
            content_id: commit_id,
            metadata: b"from-a".to_vec(),
            attested_at: now,
            kind: EntryKind::Live,
        }],
    );
    let Ok(seg_bytes) = seg.encode() else {
        panic!("encode wal");
    };
    let mut put_wal = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/w1",
        seg_bytes,
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    put_wal
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app_a.clone().oneshot(put_wal).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Also upload an OCI blob through Replica A to verify surface refresh across replicas.
    let oci_blob = b"replicated-oci-blob".to_vec();
    let oci_digest = String::from_utf8(OciNames::digest_of(&oci_blob)).unwrap_or_default();
    let put_oci = make_signed_surface_request(
        HttpMethod::POST,
        &format!("/v2/org/sync/blobs/uploads/?digest={oci_digest}"),
        Some("application/octet-stream"),
        oci_blob.clone(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [3u8; 16],
    );
    let Ok(resp) = app_a.clone().oneshot(put_oci).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Before refresh, Replica B does not see Replica A's catalog entry yet.
    let get_before = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo/replica-sync",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [10u8; 16],
    );
    let Ok(resp) = app_b.clone().oneshot(get_before).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Trigger refresh on Replica B.
    if let Err(err) = replica_b.refresh_from_store().await {
        panic!("refresh_from_store failed: {err}");
    }

    // Replica B now sees the catalog entry, pack bytes, and OCI surface blob!
    let get_after = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo/replica-sync",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [11u8; 16],
    );
    let Ok(resp) = app_b.clone().oneshot(get_after).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect catalog row");
    };
    let Ok(row) = decode_catalog_row(&body.to_bytes()) else {
        panic!("decode catalog row");
    };
    assert_eq!(row.content_id, commit_id);

    let get_pack_b = make_signed_request(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [12u8; 16],
    );
    let Ok(resp) = app_b.clone().oneshot(get_pack_b).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect pack");
    };
    assert_eq!(body.to_bytes().as_ref(), pack_bytes.as_slice());

    let Ok(get_oci_b) = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/org/sync/blobs/{oci_digest}"))
        .body(Body::empty())
    else {
        panic!("oci get req");
    };
    let Ok(resp) = app_b.clone().oneshot(get_oci_b).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect oci");
    };
    assert_eq!(body.to_bytes().as_ref(), oci_blob.as_slice());

    // Replay cache entry recorded before refresh must still reject replay (gateway masks auth failure as 404)!
    let replayed = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo?prefix=&n=100",
        Vec::new(),
        &token,
        &holder_key,
        now,
        replay_nonce,
    );
    let Ok(resp) = app_b.clone().oneshot(replayed).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // A fresh nonce on the same route still succeeds.
    let fresh = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/demo?prefix=&n=100",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [0xEFu8; 16],
    );
    let Ok(resp) = app_b.clone().oneshot(fresh).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn healthz_and_metrics_endpoints_report_live_counts() {
    let issuer_key = SigningKey::from_bytes(&[0xC1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xC2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_030_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let Ok(store_bytes) = StoreRecord::new([0xC0; 16]).encode() else {
        panic!("store encode");
    };

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = all_public_writable_exposures();
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xC0; 8], 1)),
    ) else {
        panic!("new metrics service");
    };
    let app = build_router(service.clone());

    // Initial /healthz returns {"status":"ok","packs":0,"wal_segments":0}.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/healthz")
        .body(Body::empty())
    else {
        panic!("healthz req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect healthz");
    };
    let Ok(health) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("parse healthz");
    };
    assert_eq!(
        health,
        serde_json::json!({"status": "ok", "packs": 0, "wal_segments": 0})
    );

    // Exercise gateway (/v1/store, pack PUT, WAL append), all 4 surfaces, and refresh_from_store.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/store")
        .body(Body::empty())
    else {
        panic!("store req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "metrics-pack");
    let put_pack = make_signed_request(
        HttpMethod::PUT,
        &format!("/v1/public/packs/{}", format_digest(&pack_id)),
        pack_bytes,
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let seg = build_signed_wal_segment(
        &[0xC0; 16],
        Domain::Public,
        b"w1",
        1,
        GENESIS_HASH,
        &token,
        &holder_key,
        vec![WalEntry {
            ns: b"demo".to_vec(),
            key: b"metrics".to_vec(),
            content_id: commit_id,
            metadata: Vec::new(),
            attested_at: now,
            kind: EntryKind::Live,
        }],
    );
    let Ok(seg_bytes) = seg.encode() else {
        panic!("seg bytes");
    };
    let mut put_wal = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/w1",
        seg_bytes,
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    put_wal
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(put_wal).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    for (method, uri, body) in [
        (HttpMethod::GET, "/nix-cache-info", Vec::new()),
        (HttpMethod::GET, "/reapi/v2/capabilities", Vec::new()),
        (HttpMethod::GET, "/v2/", Vec::new()),
        (
            HttpMethod::POST,
            "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL",
            serde_json::to_vec(&serde_json::json!({
                "key": "k",
                "restore_keys": [],
                "version": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            }))
            .unwrap_or_default(),
        ),
    ] {
        let Ok(req) = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
        else {
            panic!("surface probe {uri}");
        };
        let Ok(resp) = app.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK, "probe {uri}");
    }

    if let Err(err) = service.refresh_from_store().await {
        panic!("refresh_from_store: {err}");
    }

    // Verify /healthz reflects 1 pack and 1 WAL segment.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/healthz")
        .body(Body::empty())
    else {
        panic!("healthz 2");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect healthz 2");
    };
    let Ok(health) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("parse healthz 2");
    };
    assert_eq!(
        health,
        serde_json::json!({"status": "ok", "packs": 1, "wal_segments": 1})
    );

    // Verify /metrics Prometheus exposition and all counters.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/metrics")
        .body(Body::empty())
    else {
        panic!("metrics req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect metrics");
    };
    let metrics_bytes = body.to_bytes();
    let text = String::from_utf8_lossy(&metrics_bytes);
    assert!(
        text.contains("terrane_gateway_requests_total 3\n"),
        "{text}"
    );
    assert!(
        text.contains("terrane_surface_requests_total{surface=\"nix\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains("terrane_surface_requests_total{surface=\"reapi\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains("terrane_surface_requests_total{surface=\"oci\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains("terrane_surface_requests_total{surface=\"actions\"} 1\n"),
        "{text}"
    );
    assert!(text.contains("terrane_gateway_packs_total 1\n"), "{text}");
    assert!(
        text.contains("terrane_gateway_wal_segments_total 1\n"),
        "{text}"
    );
    assert!(text.contains("terrane_store_refreshes_total 1\n"), "{text}");
}

#[tokio::test]
async fn presign_endpoint_returns_real_sigv4_urls_when_configured() {
    let issuer_key = SigningKey::from_bytes(&[0xD1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xD2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_040_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let Ok(store_bytes) = StoreRecord::new([0xD0; 16]).encode() else {
        panic!("store encode");
    };

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.sigv4 = Some(SigV4Config {
        endpoint: "https://storage.googleapis.com".to_owned(),
        bucket: "terrane-prod-bucket".to_owned(),
        region: "auto".to_owned(),
        access_key_id: "GOOG1EEXAMPLEKEY".to_owned(),
        secret_access_key: "super-secret-hmac-key".to_owned(),
        session_token: None,
        path_style: true,
    });
    cfg.sigv4_prefix = "cluster-a".to_owned();

    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xD0; 8], 1)),
    ) else {
        panic!("new presign service");
    };
    let app = build_router(service);

    // Upload one verified pack so presign resolves it.
    let (_commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "presign-pack");
    let put_pack = make_signed_request(
        HttpMethod::PUT,
        &format!("/v1/public/packs/{}", format_digest(&pack_id)),
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let Ok(presign_body) = encode_presign_request(&[PresignRange::for_digest(
        pack_id,
        0,
        pack_bytes.len() as u64,
    )]) else {
        panic!("encode presign req");
    };
    let presign_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/presign",
        presign_body,
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(presign_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect presign");
    };
    let Ok(links) = decode_presign_response(&body.to_bytes()) else {
        panic!("decode presign response");
    };
    assert_eq!(links.len(), 1);
    let Some(link) = &links[0] else {
        panic!("expected presigned link");
    };
    let url = String::from_utf8_lossy(&link.url);
    assert!(
        url.starts_with(
            "https://storage.googleapis.com/terrane-prod-bucket/cluster-a/public/packs/"
        ),
        "unexpected URL: {url}"
    );
    assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"), "{url}");
    assert!(
        url.contains("X-Amz-Credential=GOOG1EEXAMPLEKEY%2F"),
        "{url}"
    );
    assert!(url.contains("X-Amz-SignedHeaders=host&"), "{url}");
    assert!(url.contains("X-Amz-Signature="), "{url}");
    assert!(!url.contains("bucket.local"), "{url}");
    assert_eq!(link.expires, now + 900);
}

#[tokio::test]
async fn unconfigured_surfaces_fail_closed_and_ref_scoped_tokens_cannot_mutate_surfaces() {
    let issuer_key = SigningKey::from_bytes(&[0xE1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xE2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_050_000u64;
    let Ok(store_bytes) = StoreRecord::new([0xE0; 16]).encode() else {
        panic!("store encode");
    };

    // (a) With exposures = [], ALL protocol surfaces must fail closed with 404.
    let empty_cfg = TerranedConfig::new(store_bytes.clone(), vec![issuer_pub.clone()]);
    let Ok(empty_svc) = TerranedService::new(
        empty_cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xE0; 8], 1)),
    ) else {
        panic!("empty svc");
    };
    let empty_app = build_router(empty_svc);

    for (method, uri) in [
        (HttpMethod::GET, "/nix-cache-info"),
        (HttpMethod::GET, "/v2/"),
        (HttpMethod::GET, "/reapi/v2/capabilities"),
        (
            HttpMethod::POST,
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        ),
    ] {
        let Ok(req) = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
        else {
            panic!("req {uri}");
        };
        let Ok(resp) = empty_app.clone().oneshot(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "unconfigured surface {uri} must return 404"
        );
    }

    // (b) Token scoped ONLY to `jobs/foo=commit` MUST be rejected (403 / PERMISSION_DENIED)
    // on Nix, OCI, REAPI, and Actions writes!
    let Some(jobs_pattern) = Pattern::parse(b"jobs/foo") else {
        panic!("pattern");
    };
    let jobs_only_root = RootBlock {
        subject: b"job-worker".to_vec(),
        grants: vec![Grant {
            domain: Domain::Public,
            pattern: jobs_pattern,
            verbs: vec![Verb::Commit],
        }],
        expiry: now + 3600,
        holder: holder_key.verifying_key().to_bytes().to_vec(),
        claims: Vec::new(),
    };
    let Ok(jobs_token) = issue_token_ed25519(&issuer_key, jobs_only_root) else {
        panic!("issue jobs token");
    };

    let mut enabled_cfg = TerranedConfig::new(store_bytes.clone(), vec![issuer_pub.clone()]);
    enabled_cfg.exposures = all_public_writable_exposures();
    let Ok(enabled_svc) = TerranedService::new(
        enabled_cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xE1; 8], 1)),
    ) else {
        panic!("enabled svc");
    };
    let enabled_app = build_router(enabled_svc);

    // Nix write with jobs/foo=commit token -> 403 Forbidden
    let nix_req = make_signed_surface_request(
        HttpMethod::PUT,
        "/nar/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar",
        None,
        b"dummy".to_vec(),
        &jobs_token,
        &holder_key,
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = enabled_app.clone().oneshot(nix_req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // OCI write with jobs/foo=commit token -> 403 Forbidden
    let oci_req = make_signed_surface_request(
        HttpMethod::POST,
        "/v2/org/app/blobs/uploads/",
        None,
        Vec::new(),
        &jobs_token,
        &holder_key,
        Verb::Commit,
        now,
        [2u8; 16],
    );
    let Ok(resp) = enabled_app.clone().oneshot(oci_req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // REAPI write with jobs/foo=commit token -> grpc-status: 7 (PERMISSION_DENIED)
    let reapi_body = encode_grpc_frame(&BatchUpdateBlobsRequest {
        instance_name: String::new(),
        requests: Vec::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let reapi_req = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        reapi_body,
        &jobs_token,
        &holder_key,
        Verb::Commit,
        now,
        [3u8; 16],
    );
    let Ok(resp) = enabled_app.clone().oneshot(reapi_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );

    // Actions write with jobs/foo=commit token -> 403 Forbidden
    let actions_body = serde_json::to_vec(&serde_json::json!({
        "key": "k",
        "version": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    }))
    .unwrap_or_default();
    let actions_req = make_signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        Some("application/json"),
        actions_body,
        &jobs_token,
        &holder_key,
        Verb::Commit,
        now,
        [4u8; 16],
    );
    let Ok(resp) = enabled_app.clone().oneshot(actions_req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // (c) Private read-only exposure: unauthenticated write must return 401 (not 403),
    // unauthenticated unsupported method must return 401 (not 405), and ALL responses
    // must include `Cache-Control: private, no-store`.
    let Ok(priv_domain) = Domain::private_from_str("team") else {
        panic!("private domain");
    };
    let mut priv_cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    priv_cfg.exposures = vec![make_exposure(
        SurfaceKind::Nix,
        "heads/surface/nix",
        priv_domain,
        false,
    )];
    let Ok(priv_svc) = TerranedService::new(
        priv_cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xE2; 8], 1)),
    ) else {
        panic!("priv svc");
    };
    let priv_app = build_router(priv_svc);

    let Ok(unauth_write) = Request::builder()
        .method(HttpMethod::PUT)
        .uri("/nar/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar")
        .body(Body::from(b"x".to_vec()))
    else {
        panic!("unauth write");
    };
    let Ok(resp) = priv_app.clone().oneshot(unauth_write).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    let Ok(unauth_bad_method) = Request::builder()
        .method(HttpMethod::PATCH)
        .uri("/nix-cache-info")
        .body(Body::empty())
    else {
        panic!("unauth bad method");
    };
    let Ok(resp) = priv_app.clone().oneshot(unauth_bad_method).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
}

#[tokio::test]
async fn reapi_zstd_decompression_bomb_is_rejected_by_max_pack() {
    let issuer_key = SigningKey::from_bytes(&[0xF1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xF2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_060_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(store_bytes) = StoreRecord::new([0xF0; 16]).encode() else {
        panic!("store encode");
    };

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.max_pack = 16 * 1024; // 16 KiB limit
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Reapi,
        "heads/surface/reapi",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xF0; 8], 1)),
    ) else {
        panic!("reapi bomb svc");
    };
    let app = build_router(service);

    // Compress 256 KiB of zeros (tiny compressed payload < 1 KiB, but 16x over max_pack!).
    let huge = vec![0u8; 256 * 1024];
    let Ok(compressed) = zstd::stream::encode_all(huge.as_slice(), 3) else {
        panic!("zstd encode");
    };
    assert!(compressed.len() < 1024);

    let huge_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &huge));
    let req_body = encode_grpc_frame(&BatchUpdateBlobsRequest {
        instance_name: String::new(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(huge_d),
            data: compressed,
            compressor: COMPRESSOR_ZSTD,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let signed = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        req_body,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(signed).await;
    let (grpc_status, raw) = grpc_status_and_body(resp).await;
    assert_eq!(
        grpc_status.as_deref(),
        Some("8"), // GRPC_RESOURCE_EXHAUSTED
        "zstd bomb exceeding cumulative decompressed cap must be rejected with RESOURCE_EXHAUSTED"
    );
    assert!(raw.is_empty());
}

#[tokio::test]
async fn multi_replica_surface_cas_conflict_refreshes_and_retries_cleanly() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0xF3; 32]);
    let holder_key = SigningKey::from_bytes(&[0xF4; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(store_bytes) = StoreRecord::new([0xF5; 16]).encode() else {
        panic!("store encode");
    };

    let replica_a = open_fs_service(
        tmp.path(),
        store_bytes.clone(),
        issuer_pub.clone(),
        &token,
        &holder_key,
        now,
        [0xF3; 8],
    )
    .await;
    let replica_b = open_fs_service(
        tmp.path(),
        store_bytes,
        issuer_pub,
        &token,
        &holder_key,
        now,
        [0xF4; 8],
    )
    .await;
    let app_a = build_router(replica_a);
    let app_b = build_router(replica_b);

    // Replica A writes OCI blob 1 (creates heads/surface/oci seq=1).
    let blob1 = b"replica-a-blob".to_vec();
    let digest1 = String::from_utf8(OciNames::digest_of(&blob1)).unwrap_or_default();
    let req_a = make_signed_surface_request(
        HttpMethod::POST,
        &format!("/v2/org/cas/blobs/uploads/?digest={digest1}"),
        Some("application/octet-stream"),
        blob1.clone(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app_a.clone().oneshot(req_a).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Replica B (still thinking heads/surface/oci does not exist!) writes OCI blob 2.
    // It hits CAS conflict, refreshes from store, retries on top of seq=1, and succeeds!
    let blob2 = b"replica-b-blob".to_vec();
    let digest2 = String::from_utf8(OciNames::digest_of(&blob2)).unwrap_or_default();
    let req_b = make_signed_surface_request(
        HttpMethod::POST,
        &format!("/v2/org/cas/blobs/uploads/?digest={digest2}"),
        Some("application/octet-stream"),
        blob2.clone(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app_b.clone().oneshot(req_b).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Both blob1 and blob2 are now served by Replica B!
    for (digest, expected) in [(digest1, blob1), (digest2, blob2)] {
        let Ok(get_req) = Request::builder()
            .method(HttpMethod::GET)
            .uri(format!("/v2/org/cas/blobs/{digest}"))
            .body(Body::empty())
        else {
            panic!("get blob");
        };
        let Ok(resp) = app_b.clone().oneshot(get_req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let Ok(body) = resp.into_body().collect().await else {
            panic!("collect");
        };
        assert_eq!(body.to_bytes().as_ref(), expected.as_slice());
    }
}

#[tokio::test]
async fn presign_without_sigv4_fails_closed_with_503() {
    let issuer_key = SigningKey::from_bytes(&[0xF6; 32]);
    let holder_key = SigningKey::from_bytes(&[0xF7; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_080_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let Ok(store_bytes) = StoreRecord::new([0xF8; 16]).encode() else {
        panic!("store encode");
    };

    let cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xF8; 8], 1)),
    ) else {
        panic!("svc");
    };
    let app = build_router(service);

    let (_cid, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "no-sigv4-pack");
    let put_pack = make_signed_request(
        HttpMethod::PUT,
        &format!("/v1/public/packs/{}", format_digest(&pack_id)),
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let Ok(presign_body) = encode_presign_request(&[PresignRange::for_digest(
        pack_id,
        0,
        pack_bytes.len() as u64,
    )]) else {
        panic!("presign req");
    };
    let presign_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/presign",
        presign_body,
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(presign_req).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn open_ended_and_suffix_pack_ranges_return_416_not_200() {
    let issuer_key = SigningKey::from_bytes(&[0xD1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xD2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_090_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let Ok(store_bytes) = StoreRecord::new([0xD3; 16]).encode() else {
        panic!("store encode");
    };

    let cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xD3; 8], 1)),
    ) else {
        panic!("svc");
    };
    let app = build_router(service);

    let (_cid, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "range-edge-pack");
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pack_id));

    let put_pack = make_signed_request(
        HttpMethod::PUT,
        &pack_uri,
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let expected_cr = format!("bytes */{}", pack_bytes.len());
    for (idx, bad_range) in ["bytes=0-", "bytes=-100", "bytes=0-3, 4-7", "bytes=10-5"]
        .into_iter()
        .enumerate()
    {
        let mut req = make_signed_request(
            HttpMethod::GET,
            &pack_uri,
            Vec::new(),
            &token,
            &holder_key,
            now,
            [(idx + 10) as u8; 16],
        );
        req.headers_mut()
            .insert(header::RANGE, header::HeaderValue::from_static(bad_range));
        let Ok(resp) = app.clone().oneshot(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range {bad_range} must return 416 rather than 200 full pack"
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_cr.as_str())
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
    }
}

#[tokio::test]
async fn reapi_bytestream_negative_read_limit_and_multiframe_write_atomicity() {
    let issuer_key = SigningKey::from_bytes(&[0xD4; 32]);
    let holder_key = SigningKey::from_bytes(&[0xD5; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_095_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(store_bytes) = StoreRecord::new([0xD6; 16]).encode() else {
        panic!("store encode");
    };

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Reapi,
        "heads/surface/reapi",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xD6; 8], 1)),
    ) else {
        panic!("svc");
    };
    let app = build_router(service);

    // 1. Multi-frame ByteStream/Write where frame 1 is malformed protobuf must fail
    //    with INVALID_ARGUMENT (3) and leave no partial session behind.
    let blob = b"atomic-bytestream-payload";
    let digest = reapi_digest_of(DigestAlg::Sha256, blob);
    let hash_str = String::from_utf8(digest.hash.clone()).unwrap_or_default();
    let bad_resource = format!("uploads/bad-session/blobs/{hash_str}/{}", blob.len());

    let mut bad_multi = encode_grpc_frame(&WriteRequest {
        resource_name: bad_resource.clone(),
        write_offset: 0,
        finish_write: false,
        data: blob[..8].to_vec(),
    });
    bad_multi.extend_from_slice(&encode_grpc_frame_raw(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF]));

    let write_req = make_signed_surface_request(
        HttpMethod::POST,
        "/google.bytestream.ByteStream/Write",
        Some("application/grpc"),
        bad_multi,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(write_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );

    let query_body = encode_grpc_frame(&QueryWriteStatusRequest {
        resource_name: bad_resource,
    });
    let Ok(query_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/google.bytestream.ByteStream/QueryWriteStatus")
        .body(Body::from(query_body))
    else {
        panic!("query req");
    };
    let Ok(resp) = app.clone().oneshot(query_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("5"),
        "aborted multi-frame write must leave no upload session"
    );

    // 2. Upload blob cleanly via valid 2-frame ByteStream/Write.
    let good_resource = format!("uploads/good-session/blobs/{hash_str}/{}", blob.len());
    let mut good_multi = encode_grpc_frame(&WriteRequest {
        resource_name: good_resource,
        write_offset: 0,
        finish_write: false,
        data: blob[..8].to_vec(),
    });
    good_multi.extend_from_slice(&encode_grpc_frame(&WriteRequest {
        resource_name: String::new(),
        write_offset: 8,
        finish_write: true,
        data: blob[8..].to_vec(),
    }));
    let write_ok_req = make_signed_surface_request(
        HttpMethod::POST,
        "/google.bytestream.ByteStream/Write",
        Some("application/grpc"),
        good_multi,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(write_ok_req).await;
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 3. ByteStream/Read with negative read_limit must return GRPC_INVALID_ARGUMENT (3).
    let read_body = encode_grpc_frame(&ReadRequest {
        resource_name: format!("blobs/{hash_str}/{}", blob.len()),
        read_offset: 0,
        read_limit: -1,
    });
    let Ok(read_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/google.bytestream.ByteStream/Read")
        .body(Body::from(read_body))
    else {
        panic!("read req");
    };
    let Ok(resp) = app.clone().oneshot(read_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
}

#[tokio::test]
async fn gateway_provenance_endorse_recall_global_recall_selector_and_access_touches() {
    let issuer_key = SigningKey::from_bytes(&[0x91; 32]);
    let admin_key = SigningKey::from_bytes(&[0x92; 32]);
    let writer_key = SigningKey::from_bytes(&[0x93; 32]);
    let endorser_key = SigningKey::from_bytes(&[0x94; 32]);
    let touch_key = SigningKey::from_bytes(&[0x95; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let endorser_pub = endorser_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_100_000u64;

    let catalog_uuid = [0x99u8; 16];
    let Ok(store_bytes) = StoreRecord::new(catalog_uuid).encode() else {
        panic!("store encode");
    };

    let Some(all_pat) = Pattern::parse(b"**") else {
        panic!("pattern");
    };
    let Ok(admin_token) = issue_token_ed25519(
        &issuer_key,
        RootBlock {
            subject: b"admin".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: all_pat.clone(),
                verbs: vec![Verb::Read, Verb::Commit, Verb::Tag, Verb::Admin],
            }],
            expiry: now + 3600,
            holder: admin_key.verifying_key().to_bytes().to_vec(),
            claims: Vec::new(),
        },
    ) else {
        panic!("admin token");
    };

    let Ok(writer_token) = issue_token_ed25519(
        &issuer_key,
        RootBlock {
            subject: b"ci-builder".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: all_pat.clone(),
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: now + 3600,
            holder: writer_key.verifying_key().to_bytes().to_vec(),
            claims: vec![
                (b"env".to_vec(), b"ci".to_vec()),
                (b"writer_id".to_vec(), b"ci1".to_vec()),
            ],
        },
    ) else {
        panic!("writer token");
    };
    let Ok(writer_token_id) = writer_token.id() else {
        panic!("writer token id");
    };

    let Ok(touch_token) = issue_token_ed25519(
        &issuer_key,
        RootBlock {
            subject: b"access-touch".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: all_pat,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: now + 3600,
            holder: touch_key.verifying_key().to_bytes().to_vec(),
            claims: vec![(b"writer_id".to_vec(), b"access-touch".to_vec())],
        },
    ) else {
        panic!("touch token");
    };

    let snap_sk = SigningKey::from_bytes(&[0x96; 32]);
    let ts_sk = SigningKey::from_bytes(&[0x97; 32]);
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
    cfg.policies = vec![QuorumPolicy {
        label_key: b"qa".to_vec(),
        label_value: b"passed".to_vec(),
        authorized_endorsers: vec![endorser_pub.clone()],
        threshold: 1,
    }];
    cfg.access_touch_bundle = Some(make_token_bundle(&touch_token, &touch_key));

    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x99; 8], 1)),
    ) else {
        panic!("service");
    };
    seed_genesis_l1_in_service(
        &service,
        &catalog_uuid,
        Domain::Public,
        &snap_sk,
        &ts_sk,
        now,
    )
    .await;
    let app = build_router(service.clone());

    // 1. Append WAL entry from `ci-builder` carrying origin claim `env=ci`.
    let content_id = Digest::new([0xAB; 32]);
    let seg = build_signed_wal_segment(
        &catalog_uuid,
        Domain::Public,
        b"ci1",
        1,
        GENESIS_HASH,
        &writer_token,
        &writer_key,
        vec![WalEntry {
            ns: b"artifacts".to_vec(),
            key: b"release-1".to_vec(),
            content_id,
            metadata: b"build-meta".to_vec(),
            attested_at: now,
            kind: EntryKind::Live,
        }],
    );
    let Ok(seg_bytes) = seg.encode() else {
        panic!("encode seg");
    };
    let mut append_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/ci1",
        seg_bytes,
        &writer_token,
        &writer_key,
        now,
        [1u8; 16],
    );
    append_req
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(append_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 2. Malformed Terrane-Selector header returns 400 Invalid.
    let mut bad_sel_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/artifacts/release-1",
        Vec::new(),
        &admin_token,
        &admin_key,
        now,
        [2u8; 16],
    );
    bad_sel_req.headers_mut().insert(
        SELECTOR_HEADER,
        header::HeaderValue::from_static("not+valid="),
    );
    let Ok(resp) = app.clone().oneshot(bad_sel_req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Selector requiring `endorsed.qa=passed` misses before endorsement.
    let endorsed_selector = Selector {
        tiers: vec![Tier {
            name: b"qa".to_vec(),
            required_labels: vec![
                ScopedLabel {
                    scope: TrustScope::Origin,
                    key: b"env".to_vec(),
                    value: b"ci".to_vec(),
                },
                ScopedLabel {
                    scope: TrustScope::Endorsed,
                    key: b"qa".to_vec(),
                    value: b"passed".to_vec(),
                },
            ],
            priority: 1,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    };
    let miss_req = make_signed_request_with_selector(
        HttpMethod::GET,
        "/v1/public/catalog/artifacts/release-1",
        Vec::new(),
        &admin_token,
        &admin_key,
        now,
        [3u8; 16],
        Some(&endorsed_selector),
    );
    let Ok(resp) = app.clone().oneshot(miss_req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 4. Submit signed Endorsement (`qa=passed`) via POST /v1/public/provenance/endorse.
    let mut endorsement = Endorsement {
        target: DigestTarget {
            catalog_id: catalog_uuid.to_vec(),
            domain: Domain::Public,
            ns: b"artifacts".to_vec(),
            key: b"release-1".to_vec(),
            content_id,
            closure_digest: None,
        },
        label_key: b"qa".to_vec(),
        label_value: b"passed".to_vec(),
        expires_at: None,
        endorser: endorser_pub,
        signature: Vec::new(),
    };
    let Ok(pre) = endorsement.preimage() else {
        panic!("endorsement preimage");
    };
    endorsement.signature = endorser_key.sign(&pre).to_bytes().to_vec();
    let Ok(endorsement_bytes) = endorsement.encode() else {
        panic!("encode endorsement");
    };
    let endorse_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/provenance/endorse",
        endorsement_bytes,
        &admin_token,
        &admin_key,
        now,
        [4u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(endorse_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 5. Selector requiring `origin.env=ci` + `endorsed.qa=passed` now succeeds AND emits an `access` LRU touch!
    let hit_req = make_signed_request_with_selector(
        HttpMethod::GET,
        "/v1/public/catalog/artifacts/release-1",
        Vec::new(),
        &admin_token,
        &admin_key,
        now,
        [5u8; 16],
        Some(&endorsed_selector),
    );
    let Ok(resp) = app.clone().oneshot(hit_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(collected) = resp.into_body().collect().await else {
        panic!("collect hit");
    };
    let body = collected.to_bytes();
    let Ok(row) = decode_catalog_row(&body) else {
        panic!("decode catalog row");
    };
    assert_eq!(row.content_id, content_id);

    // Verify the `ns = "access"` LRU touch WAL segment was written!
    let access_scan_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/catalog/access?prefix=&n=100",
        Vec::new(),
        &admin_token,
        &admin_key,
        now,
        [6u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(access_scan_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(collected) = resp.into_body().collect().await else {
        panic!("collect access scan");
    };
    let body = collected.to_bytes();
    let Ok((rows, _)) = decode_catalog_scan(&body) else {
        panic!("decode access scan");
    };
    assert_eq!(rows.len(), 1, "expected 1 emitted access LRU touch");

    // 6. Domain recall immediately hides the recalled content digest on subsequent reads!
    let recall_entry = RecallEntry {
        target: RecallTarget::ContentDigest(content_id),
        reason: b"cve-test".to_vec(),
        recalled_at: now,
    };
    let Ok(recall_bytes) = encode_recall_request(&recall_entry, None) else {
        panic!("encode recall");
    };
    let recall_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/provenance/recall",
        recall_bytes,
        &admin_token,
        &admin_key,
        now,
        [7u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(recall_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let after_recall_req = make_signed_request_with_selector(
        HttpMethod::GET,
        "/v1/public/catalog/artifacts/release-1",
        Vec::new(),
        &admin_token,
        &admin_key,
        now,
        [8u8; 16],
        Some(&endorsed_selector),
    );
    let Ok(resp) = app.clone().oneshot(after_recall_req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 7. Global TokenId recall immediately revokes `writer_token` on subsequent requests!
    let global_recall = RecallEntry {
        target: RecallTarget::TokenId {
            id: writer_token_id,
            token_expiry: writer_token.root.expiry,
        },
        reason: b"compromised-key".to_vec(),
        recalled_at: now,
    };
    let Ok(global_recall_bytes) = encode_recall_request(&global_recall, Some(&writer_token.root))
    else {
        panic!("encode global recall");
    };
    let global_recall_req = make_signed_request(
        HttpMethod::POST,
        "/v1/provenance/recall",
        global_recall_bytes,
        &admin_token,
        &admin_key,
        now,
        [9u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(global_recall_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let revoked_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/wal/ci1",
        Vec::new(),
        &writer_token,
        &writer_key,
        now,
        [10u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(revoked_req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

fn issue_domain_rw_token(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    domain: Domain,
    now: u64,
) -> Token {
    let Some(pattern) = Pattern::parse(b"**") else {
        panic!("pattern");
    };
    let root = RootBlock {
        subject: b"domain-tester".to_vec(),
        grants: vec![Grant {
            domain,
            pattern,
            verbs: vec![Verb::Read, Verb::Commit],
        }],
        expiry: now + 3600,
        holder: holder_key.verifying_key().to_bytes().to_vec(),
        claims: Vec::new(),
    };
    let Ok(token) = issue_token_ed25519(issuer_key, root) else {
        panic!("issue domain token");
    };
    token
}

fn issue_multi_domain_rw_token(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    domains: &[Domain],
    now: u64,
    writer_id: &[u8],
) -> Token {
    let Some(pattern) = Pattern::parse(b"**") else {
        panic!("pattern");
    };
    let grants = domains
        .iter()
        .cloned()
        .map(|domain| Grant {
            domain,
            pattern: pattern.clone(),
            verbs: vec![Verb::Read, Verb::Commit],
        })
        .collect();
    let root = RootBlock {
        subject: b"multi-domain-exposure".to_vec(),
        grants,
        expiry: now + 3600,
        holder: holder_key.verifying_key().to_bytes().to_vec(),
        claims: vec![(b"writer_id".to_vec(), writer_id.to_vec())],
    };
    let Ok(token) = issue_token_ed25519(issuer_key, root) else {
        panic!("issue multi-domain token");
    };
    token
}

#[tokio::test]
async fn reapi_cross_domain_authz_and_private_cache_control() {
    let issuer_key = SigningKey::from_bytes(&[0xB1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xB2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_100_000u64;

    let Ok(domain_a) = Domain::private_from_str("tenant-a") else {
        panic!("domain a");
    };
    let Ok(domain_b) = Domain::private_from_str("tenant-b") else {
        panic!("domain b");
    };
    let public_token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let token_a = issue_domain_rw_token(&issuer_key, &holder_key, domain_a.clone(), now);
    let token_b = issue_domain_rw_token(&issuer_key, &holder_key, domain_b.clone(), now);
    let exposure_token = issue_multi_domain_rw_token(
        &issuer_key,
        &holder_key,
        &[Domain::Public, domain_a.clone(), domain_b.clone()],
        now,
        b"reapi-w1",
    );

    let Ok(store_bytes) = StoreRecord::new([0xB3; 16]).encode() else {
        panic!("store encode");
    };
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Reapi,
        "heads/surface/reapi",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&exposure_token, &holder_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xB3; 8], 1)),
    ) else {
        panic!("svc");
    };
    let app = build_router(service.clone());

    let secret_blob = b"tenant-a-private-artifact".to_vec();
    let secret_digest = reapi_digest_of(DigestAlg::Sha256, &secret_blob);
    let secret_proto = ProtoDigest::from_blob(&secret_digest);
    let secret_hash = String::from_utf8(secret_digest.hash.clone()).unwrap_or_default();

    // 1. Authorized tenant-a token uploads a blob into `private/tenant-a` and receives
    //    `Cache-Control: private, no-store` even though the exposure default is Domain::Public.
    let write_a_body = encode_grpc_frame(&BatchUpdateBlobsRequest {
        instance_name: "private/tenant-a".to_owned(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(secret_proto.clone()),
            data: secret_blob.clone(),
            compressor: COMPRESSOR_IDENTITY,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let write_a_req = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        write_a_body.clone(),
        &token_a,
        &holder_key,
        domain_a.clone(),
        "heads/surface/reapi",
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(write_a_req).await;
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 2. Unauthenticated `public_read` MUST be DENIED on `private/tenant-a` across all read RPCs,
    //    and every rejection MUST carry `Cache-Control: private, no-store`.
    let read_rpcs: Vec<(&str, Vec<u8>)> = vec![
        (
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
            encode_grpc_frame(&GetCapabilitiesRequest {
                instance_name: "private/tenant-a".to_owned(),
            }),
        ),
        (
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "private/tenant-a".to_owned(),
                blob_digests: vec![secret_proto.clone()],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
        ),
        (
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            encode_grpc_frame(&BatchReadBlobsRequest {
                instance_name: "private/tenant-a".to_owned(),
                digests: vec![secret_proto.clone()],
                acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
        ),
        (
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            encode_grpc_frame(&GetActionResultRequest {
                instance_name: "private/tenant-a".to_owned(),
                action_digest: Some(secret_proto.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
        ),
        (
            "/google.bytestream.ByteStream/Read",
            encode_grpc_frame(&ReadRequest {
                resource_name: format!(
                    "private/tenant-a/blobs/{secret_hash}/{}",
                    secret_blob.len()
                ),
                read_offset: 0,
                read_limit: 0,
            }),
        ),
        (
            "/google.bytestream.ByteStream/QueryWriteStatus",
            encode_grpc_frame(&QueryWriteStatusRequest {
                resource_name: format!(
                    "private/tenant-a/uploads/u1/blobs/{secret_hash}/{}",
                    secret_blob.len()
                ),
            }),
        ),
    ];
    for (uri, body) in &read_rpcs {
        let Ok(unauth_req) = Request::builder()
            .method(HttpMethod::POST)
            .uri(*uri)
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(body.clone()))
        else {
            panic!("unauth req {uri}");
        };
        let Ok(resp) = app.clone().oneshot(unauth_req).await;
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("5"),
            "unauthenticated read on private/tenant-a ({uri}) must collapse to NOT_FOUND (hide_existence)"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store"),
            "private REAPI rejection ({uri}) must carry Cache-Control: private, no-store"
        );
    }

    // 3. A token issued for Domain::Public MUST NOT authorize reading or writing `private/tenant-a`
    //    (whether proof is signed for Domain::Public or Domain::Private("tenant-a")).
    let pub_read_signed_priv = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
        Some("application/grpc"),
        read_rpcs[2].1.clone(),
        &public_token,
        &holder_key,
        domain_a.clone(),
        "heads/surface/reapi",
        Verb::Read,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(pub_read_signed_priv).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("5"),
        "public token reading private/tenant-a must collapse to NOT_FOUND (hide_existence)"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    let pub_write_signed_pub = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        write_a_body.clone(),
        &public_token,
        &holder_key,
        Domain::Public,
        "heads/surface/reapi",
        Verb::Commit,
        now,
        [3u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(pub_write_signed_pub).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("5"),
        "public token with public proof writing private/tenant-a must collapse to NOT_FOUND (hide_existence)"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 4. A token issued for `private/tenant-b` MUST NOT authorize reading or writing `private/tenant-a`.
    let b_read_a = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
        Some("application/grpc"),
        read_rpcs[2].1.clone(),
        &token_b,
        &holder_key,
        domain_a.clone(),
        "heads/surface/reapi",
        Verb::Read,
        now,
        [4u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(b_read_a).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("5"),
        "tenant-b token reading private/tenant-a must collapse to NOT_FOUND (hide_existence)"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    let b_write_a = make_signed_surface_request_for(
        HttpMethod::POST,
        "/google.bytestream.ByteStream/Write",
        Some("application/grpc"),
        encode_grpc_frame(&WriteRequest {
            resource_name: format!(
                "private/tenant-a/uploads/u2/blobs/{secret_hash}/{}",
                secret_blob.len()
            ),
            write_offset: 0,
            finish_write: true,
            data: secret_blob.clone(),
        }),
        &token_b,
        &holder_key,
        domain_a.clone(),
        "heads/surface/reapi",
        Verb::Commit,
        now,
        [5u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(b_write_a).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("5"),
        "tenant-b token writing private/tenant-a via ByteStream must collapse to NOT_FOUND (hide_existence)"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 5. Authorized tenant-a token CAN read its own blob from `private/tenant-a` with
    //    `Cache-Control: private, no-store`.
    let a_read_a = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
        Some("application/grpc"),
        read_rpcs[2].1.clone(),
        &token_a,
        &holder_key,
        domain_a.clone(),
        "heads/surface/reapi",
        Verb::Read,
        now,
        [6u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(a_read_a).await;
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    let (grpc_status, raw) = grpc_status_and_body(resp).await;
    assert_eq!(grpc_status.as_deref(), Some("0"));
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(brb) = BatchReadBlobsResponse::decode(frames[0]) else {
        panic!("decode brb");
    };
    assert_eq!(brb.responses[0].data, secret_blob);

    // 6. H8: Authenticated FindMissingBlobs against an uninitialized private domain (`private/tenant-b`)
    //    MUST NOT insert an entry into `reapi_domain_states`.
    let fmb_b = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
        Some("application/grpc"),
        encode_grpc_frame(&FindMissingBlobsRequest {
            instance_name: "private/tenant-b".to_owned(),
            blob_digests: vec![secret_proto.clone()],
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &token_b,
        &holder_key,
        domain_b,
        "heads/surface/reapi",
        Verb::Read,
        now,
        [7u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(fmb_b).await;
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    let domain_b_check =
        Domain::private_from_str("tenant-b").unwrap_or_else(|e| panic!("domain tenant-b: {e}"));
    let has_tenant_b = service
        .with_state(|s| s.gateway.store.get_shelf(&domain_b_check).is_some())
        .await;
    assert!(
        !has_tenant_b,
        "read-only FindMissingBlobs must not insert empty shelf for private/tenant-b"
    );

    // 7. H7: UpdateActionResult referencing a missing output blob MUST fail with
    //    FAILED_PRECONDITION (9) over HTTP/gRPC.
    let missing_out =
        ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"never-uploaded"));
    let action_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"dangling-action"));
    let uar_missing = make_signed_surface_request_for(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        Some("application/grpc"),
        encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: "private/tenant-a".to_owned(),
            action_digest: Some(action_d),
            action_result: Some(ActionResult {
                output_files: vec![OutputFile {
                    path: "poisoned.o".to_owned(),
                    digest: Some(missing_out),
                    is_executable: false,
                    contents: Vec::new(),
                    ..Default::default()
                }],
                output_directories: Vec::new(),
                exit_code: 0,
                stdout_raw: Vec::new(),
                stdout_digest: None,
                stderr_raw: Vec::new(),
                stderr_digest: None,
                ..Default::default()
            }),
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &token_a,
        &holder_key,
        domain_a,
        "heads/surface/reapi",
        Verb::Commit,
        now,
        [8u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(uar_missing).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("9"),
        "UpdateActionResult with missing output blob must return FAILED_PRECONDITION"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
}

#[tokio::test]
async fn reapi_private_domains_persist_signed_wal_across_fs_store_restart_and_stay_isolated() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0xC1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xC2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();

    let Ok(domain_a) = Domain::private_from_str("team-a") else {
        panic!("domain team-a");
    };
    let Ok(domain_b) = Domain::private_from_str("team-b") else {
        panic!("domain team-b");
    };
    let public_token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let token_a = issue_domain_rw_token(&issuer_key, &holder_key, domain_a.clone(), now);
    let token_b = issue_domain_rw_token(&issuer_key, &holder_key, domain_b.clone(), now);
    let exposure_token = issue_multi_domain_rw_token(
        &issuer_key,
        &holder_key,
        &[Domain::Public, domain_a.clone(), domain_b.clone()],
        now,
        b"reapi-multi",
    );

    let Ok(store_bytes) = StoreRecord::new([0xC0; 16]).encode() else {
        panic!("encode store record");
    };

    // Prepare fixtures:
    // - A nested OutputDirectory (`root_dir -> sub_dir -> leaf.txt`) in `private/team-a`
    // - A ByteStream-uploaded blob in `private/team-a`
    // - A post-restart blob written on Instance 2 to verify WAL seq chaining
    let leaf_bytes = b"team-a-nested-leaf-content".to_vec();
    let leaf_digest = reapi_digest_of(DigestAlg::Sha256, &leaf_bytes);
    let leaf_proto = ProtoDigest::from_blob(&leaf_digest);

    let sub_dir_bytes = Directory {
        files: vec![FileNode {
            name: "leaf.txt".to_owned(),
            digest: Some(leaf_proto.clone()),
            is_executable: false,
            ..Default::default()
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let sub_dir_digest = reapi_digest_of(DigestAlg::Sha256, &sub_dir_bytes);
    let sub_dir_proto = ProtoDigest::from_blob(&sub_dir_digest);

    let root_dir_bytes = Directory {
        files: Vec::new(),
        directories: vec![DirectoryNode {
            name: "sub".to_owned(),
            digest: Some(sub_dir_proto.clone()),
        }],
        symlinks: Vec::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let root_dir_digest = reapi_digest_of(DigestAlg::Sha256, &root_dir_bytes);
    let root_dir_proto = ProtoDigest::from_blob(&root_dir_digest);

    let bs_blob = b"team-a-bytestream-persisted-blob".to_vec();
    let bs_digest = reapi_digest_of(DigestAlg::Sha256, &bs_blob);
    let bs_proto = ProtoDigest::from_blob(&bs_digest);
    let bs_hash = String::from_utf8(bs_digest.hash.clone()).unwrap_or_default();

    let action_digest = reapi_digest_of(DigestAlg::Sha256, b"team-a-nested-action");
    let action_proto = ProtoDigest::from_blob(&action_digest);
    let action_result = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/artifact".to_owned(),
            digest: Some(bs_proto.clone()),
            is_executable: true,
            contents: Vec::new(),
            ..Default::default()
        }],
        output_directories: vec![OutputDirectory {
            path: "out_tree".to_owned(),
            tree_digest: None,
            is_topologically_sorted: false,
            root_directory_digest: Some(root_dir_proto.clone()),
        }],
        exit_code: 0,
        stdout_raw: b"team-a ok".to_vec(),
        stdout_digest: None,
        stderr_raw: Vec::new(),
        stderr_digest: None,
        ..Default::default()
    };

    // --- Instance 1: write CAS blobs + ActionResult to `private/team-a` ---
    {
        let svc1 = open_fs_service(
            tmp.path(),
            store_bytes.clone(),
            issuer_pub.clone(),
            &exposure_token,
            &holder_key,
            now,
            [0xC1; 8],
        )
        .await;
        let app1 = build_router(svc1);

        // 1. Upload `root_dir` and `sub_dir` (NOT `leaf.txt`) + `bs_blob` via ByteStream.
        let batch_dirs = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                requests: vec![
                    BatchUpdateBlobsRequestEntry {
                        digest: Some(root_dir_proto.clone()),
                        data: root_dir_bytes.clone(),
                        compressor: COMPRESSOR_IDENTITY,
                    },
                    BatchUpdateBlobsRequestEntry {
                        digest: Some(sub_dir_proto.clone()),
                        data: sub_dir_bytes.clone(),
                        compressor: COMPRESSOR_IDENTITY,
                    },
                ],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [1u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(batch_dirs).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let bs_write = make_signed_surface_request_for(
            HttpMethod::POST,
            "/google.bytestream.ByteStream/Write",
            Some("application/grpc"),
            encode_grpc_frame(&WriteRequest {
                resource_name: format!(
                    "private/team-a/uploads/persist-1/blobs/{bs_hash}/{}",
                    bs_blob.len()
                ),
                write_offset: 0,
                finish_write: true,
                data: bs_blob.clone(),
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [2u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(bs_write).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // 2. Transitive check: UpdateActionResult MUST fail with FAILED_PRECONDITION (9)
        //    while nested `leaf.txt` inside `root_dir -> sub_dir` is still missing!
        let uar_body = encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: "private/team-a".to_owned(),
            action_digest: Some(action_proto.clone()),
            action_result: Some(action_result.clone()),
            digest_function: DIGEST_FUNCTION_SHA256,
        });
        let uar_missing = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            Some("application/grpc"),
            uar_body.clone(),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [3u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(uar_missing).await;
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("9"),
            "UpdateActionResult must reject OutputDirectory with missing transitive leaf file"
        );

        // 3. Upload `leaf.txt`, then UpdateActionResult succeeds and persists to WAL.
        let batch_leaf = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(leaf_proto.clone()),
                    data: leaf_bytes.clone(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [4u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(batch_leaf).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let uar_ok = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            Some("application/grpc"),
            uar_body,
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [5u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(uar_ok).await;
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    }

    // Verify real signed WAL segments and TRNPACK delta packs exist on FsStore under
    // `private/team-a/wal/reapi-multi/` and carry `reapi-cas` / `reapi-ac` entries.
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("open fs store to inspect WAL");
        };
        let Ok(listed) = fs.list_prefix("private/team-a/wal/reapi-multi/").await else {
            panic!("list private/team-a WAL");
        };
        let wal_keys: Vec<String> = listed
            .iter()
            .filter(|e| e.key.ends_with(".wal"))
            .map(|e| e.key.clone())
            .collect();
        let pack_keys: Vec<String> = listed
            .iter()
            .filter(|e| e.key.ends_with(".pack"))
            .map(|e| e.key.clone())
            .collect();
        assert_eq!(
            wal_keys.len(),
            4,
            "expected 4 signed WAL segments under private/team-a/wal/reapi-multi/, found {wal_keys:?}"
        );
        assert!(
            !pack_keys.is_empty(),
            "expected TRNPACK delta packs under private/team-a/wal/reapi-multi/packs/"
        );

        let mut saw_cas = false;
        let mut saw_ac = false;
        for key in &wal_keys {
            let Ok(Some(obj)) = fs.get(key).await else {
                panic!("read WAL segment {key}");
            };
            let Ok(seg) = WalSegment::decode(&obj.value) else {
                panic!("decode WAL segment {key}");
            };
            assert_eq!(seg.header.domain, domain_a);
            for entry in &seg.entries {
                if entry.ns == REAPI_CAS_NAMESPACE {
                    saw_cas = true;
                }
                if entry.ns == REAPI_AC_NAMESPACE {
                    saw_ac = true;
                }
            }
        }
        assert!(
            saw_cas && saw_ac,
            "expected both reapi-cas and reapi-ac WAL entries"
        );
    }

    // --- Instance 2: full `terraned` restart on the SAME FsStore ---
    let post_restart_blob = b"team-a-written-after-restart".to_vec();
    let post_restart_digest = reapi_digest_of(DigestAlg::Sha256, &post_restart_blob);
    let post_restart_proto = ProtoDigest::from_blob(&post_restart_digest);

    {
        let svc2 = open_fs_service(
            tmp.path(),
            store_bytes.clone(),
            issuer_pub.clone(),
            &exposure_token,
            &holder_key,
            now,
            [0xC2; 8],
        )
        .await;
        let app2 = build_router(svc2.clone());

        // Lazy loading: before any request targets `private/team-a`, it is NOT
        // eagerly loaded into gateway shelves.
        let pre_loaded = svc2
            .with_state(|s| s.gateway.store.get_shelf(&domain_a).is_some())
            .await;
        assert!(
            !pre_loaded,
            "private/team-a must load lazily on first authorized access after restart"
        );

        // Isolation 1: `"public"` MUST NOT see `private/team-a` blobs or ActionResult.
        let fmb_pub = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "public".to_owned(),
                blob_digests: vec![leaf_proto.clone(), bs_proto.clone()],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &public_token,
            &holder_key,
            Domain::Public,
            "heads/surface/reapi",
            Verb::Read,
            now,
            [10u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(fmb_pub).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames public fmb");
        };
        let Ok(fmb_resp) = FindMissingBlobsResponse::decode(frames[0]) else {
            panic!("decode public fmb");
        };
        assert_eq!(
            fmb_resp.missing_blob_digests.len(),
            2,
            "public domain must not see private/team-a blobs"
        );

        // Isolation 2 + H8 DoS protection: `"private/team-b"` MUST NOT see
        // `private/team-a` blobs AND querying empty `private/team-b` must NOT
        // allocate entries in `reapi_domain_states` or `hydrated_reapi_domains`.
        let fmb_b = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "private/team-b".to_owned(),
                blob_digests: vec![leaf_proto.clone(), bs_proto.clone()],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_b,
            &holder_key,
            domain_b.clone(),
            "heads/surface/reapi",
            Verb::Read,
            now,
            [11u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(fmb_b).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames team-b fmb");
        };
        let Ok(fmb_resp) = FindMissingBlobsResponse::decode(frames[0]) else {
            panic!("decode team-b fmb");
        };
        assert_eq!(
            fmb_resp.missing_blob_digests.len(),
            2,
            "private/team-b must not see private/team-a blobs"
        );
        let has_b = svc2
            .with_state(|s| s.gateway.store.get_shelf(&domain_b).is_some())
            .await;
        assert!(
            !has_b,
            "read-only probe for empty private/team-b must not allocate shelf state"
        );

        // Lazy hydration hit: authorized `"private/team-a"` finds ALL persisted blobs
        // and ActionResult after restart!
        let fmb_a = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                blob_digests: vec![
                    leaf_proto.clone(),
                    sub_dir_proto.clone(),
                    root_dir_proto.clone(),
                    bs_proto.clone(),
                ],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Read,
            now,
            [12u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(fmb_a).await;
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames team-a fmb");
        };
        let Ok(fmb_resp) = FindMissingBlobsResponse::decode(frames[0]) else {
            panic!("decode team-a fmb");
        };
        assert!(
            fmb_resp.missing_blob_digests.is_empty(),
            "all persisted private/team-a CAS blobs must be present after restart"
        );

        let loaded_a = svc2
            .with_state(|s| s.gateway.store.get_shelf(&domain_a).is_some())
            .await;
        assert!(
            loaded_a,
            "private/team-a metadata shelf must be loaded after first authorized access"
        );

        // Read persisted ByteStream blob back from `private/team-a`.
        let bs_read = make_signed_surface_request_for(
            HttpMethod::POST,
            "/google.bytestream.ByteStream/Read",
            Some("application/grpc"),
            encode_grpc_frame(&ReadRequest {
                resource_name: format!("private/team-a/blobs/{bs_hash}/{}", bs_blob.len()),
                read_offset: 0,
                read_limit: 0,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Read,
            now,
            [13u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(bs_read).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames bs read");
        };
        let Ok(read_resp) = ReadResponse::decode(frames[0]) else {
            panic!("decode ReadResponse");
        };
        assert_eq!(read_resp.data, bs_blob);

        // Read persisted ActionResult back from `private/team-a`.
        let gar_a = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            Some("application/grpc"),
            encode_grpc_frame(&GetActionResultRequest {
                instance_name: "private/team-a".to_owned(),
                action_digest: Some(action_proto.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Read,
            now,
            [14u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(gar_a).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames gar");
        };
        let Ok(got_ar) = ActionResult::decode(frames[0]) else {
            panic!("decode ActionResult");
        };
        assert_eq!(got_ar, action_result);

        // Open a second live replica (`svc_replica`) with `private/team-a` already
        // hydrated, then write one more blob via `svc2` and verify `refresh_from_store`
        // updates `svc_replica`'s cached `private/team-a` state!
        let svc_replica = open_fs_service(
            tmp.path(),
            store_bytes.clone(),
            issuer_pub.clone(),
            &exposure_token,
            &holder_key,
            now,
            [0xC3; 8],
        )
        .await;
        let app_replica = build_router(svc_replica.clone());

        // Trigger lazy hydration of `private/team-a` on `svc_replica` before the new write.
        let warm_replica = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                blob_digests: vec![post_restart_proto.clone()],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Read,
            now,
            [15u8; 16],
        );
        let Ok(resp) = app_replica.clone().oneshot(warm_replica).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // Append WAL seq 5 on `svc2`.
        let write_post = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(post_restart_proto.clone()),
                    data: post_restart_blob.clone(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [16u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(write_post).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // Refresh `svc_replica` and verify `hydrate_dirty_surfaces` reloaded `private/team-a`!
        assert!(svc_replica.refresh_from_store().await.is_ok());
        let read_post_replica = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchReadBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                digests: vec![post_restart_proto.clone()],
                acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token_a,
            &holder_key,
            domain_a,
            "heads/surface/reapi",
            Verb::Read,
            now,
            [17u8; 16],
        );
        let Ok(resp) = app_replica.oneshot(read_post_replica).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames replica read");
        };
        let Ok(brb) = BatchReadBlobsResponse::decode(frames[0]) else {
            panic!("decode replica brb");
        };
        assert_eq!(brb.responses[0].data, post_restart_blob);
    }
}

#[tokio::test]
async fn reapi_per_domain_single_domain_token_bundles_persist_independently_across_restart() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0xD1; 32]);
    let pub_holder_key = SigningKey::from_bytes(&[0xD2; 32]);
    let team_a_holder_key = SigningKey::from_bytes(&[0xD3; 32]);
    let team_b_holder_key = SigningKey::from_bytes(&[0xD4; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();

    let Ok(domain_a) = Domain::private_from_str("team-a") else {
        panic!("domain team-a");
    };
    let Ok(domain_b) = Domain::private_from_str("team-b") else {
        panic!("domain team-b");
    };

    // Single-domain least-privilege tokens:
    // - `public_token` ONLY grants `Domain::Public` (writer `w-public`)
    // - `team_a_token` ONLY grants `Domain::Private("team-a")` (writer `w-team-a`)
    // - `team_b_token` ONLY grants `Domain::Private("team-b")` (not registered in `reapi_domain_bundles`)
    let public_token =
        issue_public_rw_token_with_writer(&issuer_key, &pub_holder_key, now, b"w-public");
    let team_a_token = issue_multi_domain_rw_token(
        &issuer_key,
        &team_a_holder_key,
        std::slice::from_ref(&domain_a),
        now,
        b"w-team-a",
    );
    let team_b_token = issue_multi_domain_rw_token(
        &issuer_key,
        &team_b_holder_key,
        std::slice::from_ref(&domain_b),
        now,
        b"w-team-b",
    );

    let Ok(store_bytes) = StoreRecord::new([0xD0; 16]).encode() else {
        panic!("encode store record");
    };

    let open_svc = |nonce_prefix: [u8; 8]| {
        let dir = tmp.path().to_path_buf();
        let store_bytes = store_bytes.clone();
        let issuer_pub = issuer_pub.clone();
        let public_bundle = make_token_bundle(&public_token, &pub_holder_key);
        let team_a_bundle = make_token_bundle(&team_a_token, &team_a_holder_key);
        let domain_a = domain_a.clone();
        async move {
            let Ok(fs) = FsStore::open(&dir) else {
                panic!("open fs store");
            };
            let nonces = Arc::new(CounterNonceSource::new(nonce_prefix, 1));
            let Ok(typed) = TypedStore::open_create_only(
                DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
                "",
                nonces.as_ref(),
            )
            .await
            else {
                panic!("probe fs store");
            };
            let clock = Arc::new(ManualClock::new(now, now));
            let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
            cfg.exposures = vec![make_exposure(
                SurfaceKind::Reapi,
                "heads/surface/reapi",
                Domain::Public,
                true,
            )];
            cfg.exposure_bundles.insert(SurfaceId::Reapi, public_bundle);
            cfg.reapi_domain_bundles.insert(domain_a, team_a_bundle);
            match TerranedService::open(cfg, typed, clock, nonces).await {
                Ok(svc) => svc,
                Err(err) => panic!("open terraned service: {err}"),
            }
        }
    };

    let pub_blob = b"public-single-domain-token-blob".to_vec();
    let pub_proto = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &pub_blob));
    let team_a_blob = b"team-a-single-domain-token-blob".to_vec();
    let team_a_proto = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &team_a_blob));
    let team_b_blob = b"team-b-unconfigured-domain-blob".to_vec();
    let team_b_proto = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &team_b_blob));

    // --- Instance 1: write to `public` (default bundle), `private/team-a` (per-domain bundle),
    //     and attempt write to unconfigured `private/team-b` (must fail closed & roll back). ---
    {
        let svc1 = open_svc([0xD1; 8]).await;
        let app1 = build_router(svc1.clone());

        let write_pub = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "public".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(pub_proto.clone()),
                    data: pub_blob.clone(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &public_token,
            &pub_holder_key,
            Domain::Public,
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [1u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(write_pub).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let write_a = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(team_a_proto.clone()),
                    data: team_a_blob.clone(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &team_a_token,
            &team_a_holder_key,
            domain_a.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [2u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(write_a).await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // `private/team-b` has no per-domain bundle and the default bundle only covers `public`:
        // persistence MUST fail closed with GRPC_INTERNAL ("13") and roll back in-memory state.
        let write_b = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/team-b".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(team_b_proto.clone()),
                    data: team_b_blob,
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &team_b_token,
            &team_b_holder_key,
            domain_b.clone(),
            "heads/surface/reapi",
            Verb::Commit,
            now,
            [3u8; 16],
        );
        let Ok(resp) = app1.clone().oneshot(write_b).await;
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("13"),
            "writing to a private domain without an authorizing exposure/per-domain TokenBundle must fail closed"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        let has_b_after_rollback = svc1
            .with_state(|s| s.gateway.store.get_shelf(&domain_b).is_some())
            .await;
        assert!(
            !has_b_after_rollback,
            "failed persistence on brand-new private/team-b must not leave a shelf entry behind"
        );
    }

    // Verify separate writer directories on disk: `public/wal/w-public/` and `private/team-a/wal/w-team-a/`.
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("open fs store");
        };
        let Ok(pub_wals) = fs.list_prefix("public/wal/w-public/").await else {
            panic!("list public wal");
        };
        let Ok(a_wals) = fs.list_prefix("private/team-a/wal/w-team-a/").await else {
            panic!("list team-a wal");
        };
        let Ok(b_wals) = fs.list_prefix("private/team-b/").await else {
            panic!("list team-b");
        };
        assert!(pub_wals.iter().any(|e| e.key.ends_with(".wal")));
        assert!(a_wals.iter().any(|e| e.key.ends_with(".wal")));
        assert!(
            b_wals.is_empty(),
            "failed private/team-b write must not leave WAL files on disk"
        );
    }

    // --- Instance 2: restart and confirm both `public` and `private/team-a` survived ---
    {
        let svc2 = open_svc([0xD2; 8]).await;
        let app2 = build_router(svc2);

        let read_pub = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchReadBlobsRequest {
                instance_name: "public".to_owned(),
                digests: vec![pub_proto],
                acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &public_token,
            &pub_holder_key,
            Domain::Public,
            "heads/surface/reapi",
            Verb::Read,
            now,
            [4u8; 16],
        );
        let Ok(resp) = app2.clone().oneshot(read_pub).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames pub");
        };
        let Ok(brb) = BatchReadBlobsResponse::decode(frames[0]) else {
            panic!("decode pub brb");
        };
        assert_eq!(brb.responses[0].data, pub_blob);

        let read_a = make_signed_surface_request_for(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchReadBlobsRequest {
                instance_name: "private/team-a".to_owned(),
                digests: vec![team_a_proto],
                acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &team_a_token,
            &team_a_holder_key,
            domain_a,
            "heads/surface/reapi",
            Verb::Read,
            now,
            [5u8; 16],
        );
        let Ok(resp) = app2.oneshot(read_a).await;
        let (grpc_status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(grpc_status.as_deref(), Some("0"));
        let Ok(frames) = decode_grpc_frames(&raw) else {
            panic!("frames team-a");
        };
        let Ok(brb) = BatchReadBlobsResponse::decode(frames[0]) else {
            panic!("decode team-a brb");
        };
        assert_eq!(brb.responses[0].data, team_a_blob);
    }
}

#[tokio::test]
async fn actions_blocklist_oom_duplicate_rejection_unpredictable_tokens_and_writer_isolation() {
    let issuer_key = SigningKey::from_bytes(&[0xB1; 32]);
    let writer_a_key = SigningKey::from_bytes(&[0xB2; 32]);
    let writer_b_key = SigningKey::from_bytes(&[0xB3; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_200_000u64;

    let token_a = issue_public_rw_token(&issuer_key, &writer_a_key, now);
    let token_b = issue_public_rw_token(&issuer_key, &writer_b_key, now);
    let Ok(store_bytes) = StoreRecord::new([0xB0; 16]).encode() else {
        panic!("store encode");
    };

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.max_pack = 1024; // Tight cap to test cumulative BlockList OOM rejection.
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Actions,
        "heads/surface/actions",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token_a, &writer_a_key);
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xB4; 8], 1)),
    ) else {
        panic!("new actions svc");
    };
    let app = build_router(service);

    // 1. Writer A creates an upload session -> URL must use a 32-char hex token, not "1".
    let version = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let create_body = serde_json::to_vec(&serde_json::json!({
        "key": "cache-sec-test",
        "version": version
    }))
    .unwrap_or_default();
    let create_req = make_signed_surface_request_for(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        Some("application/json"),
        create_body,
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(create_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect create");
    };
    let Ok(created): Result<serde_json::Value, _> = serde_json::from_slice(&body.to_bytes()) else {
        panic!("parse create json");
    };
    let upload_url = created["signed_upload_url"].as_str().unwrap_or_default();
    let token_part = upload_url
        .strip_prefix("/_terrane/actions-upload/")
        .unwrap_or_default();
    assert_eq!(
        token_part.len(),
        32,
        "upload token must be a 32-char hex nonce, got {token_part:?}"
    );
    assert!(
        token_part.bytes().all(|b| b.is_ascii_hexdigit()),
        "upload token must be hex: {token_part:?}"
    );

    // 2. Writer B MUST NOT be able to PUT blocks into Writer A's upload session.
    let block_uri_1 = format!("{upload_url}?comp=block&blockid=YmxrMQ%3D%3D");
    let b_put = make_signed_surface_request_for(
        HttpMethod::PUT,
        &block_uri_1,
        Some("application/octet-stream"),
        vec![0xAA; 600],
        &token_b,
        &writer_b_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [2u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(b_put).await;
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "different writer token must be denied staging blocks into writer A's session"
    );

    // 3. Writer A stages blk1 (600 bytes), overwrites blk1 (600 bytes -> MUST NOT leak
    //    into cumulative staged_bytes and hit 413), then stages blk2 (500 bytes -> 1100 > 1024 -> 413).
    let a_put1 = make_signed_surface_request_for(
        HttpMethod::PUT,
        &block_uri_1,
        Some("application/octet-stream"),
        vec![0x11; 600],
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [3u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(a_put1).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let a_put1_overwrite = make_signed_surface_request_for(
        HttpMethod::PUT,
        &block_uri_1,
        Some("application/octet-stream"),
        vec![0x33; 600],
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [4u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(a_put1_overwrite).await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "overwriting same block_id must replace prior block in place without double-counting size"
    );

    let block_uri_2 = format!("{upload_url}?comp=block&blockid=YmxrMg%3D%3D");
    let a_put2_oversized = make_signed_surface_request_for(
        HttpMethod::PUT,
        &block_uri_2,
        Some("application/octet-stream"),
        vec![0x22; 500],
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [5u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(a_put2_oversized).await;
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "staging cumulative blocks > max_pack must return 413"
    );

    // 4. Duplicate block IDs in `<BlockList>` MUST be rejected with 400 Bad Request
    //    (preventing OOM bomb from repeating a staged block thousands of times).
    let blocklist_uri = format!("{upload_url}?comp=blocklist");
    let dup_xml =
        b"<BlockList><Latest>YmxrMQ==</Latest><Latest>YmxrMQ==</Latest></BlockList>".to_vec();
    let dup_req = make_signed_surface_request_for(
        HttpMethod::PUT,
        &blocklist_uri,
        Some("application/xml"),
        dup_xml,
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [6u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(dup_req).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "duplicate block IDs in <BlockList> must be rejected"
    );

    // 5. Writer A overwrites blk1 with a small payload, commits valid blocklist, and
    //    Writer B MUST NOT be able to finalize Writer A's session.
    let a_overwrite = make_signed_surface_request_for(
        HttpMethod::PUT,
        &block_uri_1,
        Some("application/octet-stream"),
        b"small-archive".to_vec(),
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [7u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(a_overwrite).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let ok_xml = b"<BlockList><Latest>YmxrMQ==</Latest></BlockList>".to_vec();
    let ok_bl = make_signed_surface_request_for(
        HttpMethod::PUT,
        &blocklist_uri,
        Some("application/xml"),
        ok_xml,
        &token_a,
        &writer_a_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [8u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(ok_bl).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let fin_body = serde_json::to_vec(&serde_json::json!({
        "key": "cache-sec-test",
        "version": version,
        "size_bytes": 13
    }))
    .unwrap_or_default();
    let b_fin = make_signed_surface_request_for(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
        Some("application/json"),
        fin_body,
        &token_b,
        &writer_b_key,
        Domain::Public,
        "heads/surface/actions",
        Verb::Commit,
        now,
        [9u8; 16],
    );
    let Ok(resp) = app.oneshot(b_fin).await;
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "different writer must not be able to finalize writer A's upload session"
    );
}

#[tokio::test]
async fn gateway_selector_ordering_exact_private_cache_control_closure_and_private_hide_existence()
{
    let issuer_key = SigningKey::from_bytes(&[0xE1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xE2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_300_000u64;
    let catalog_uuid = [0xE0; 16];
    let Ok(store_bytes) = StoreRecord::new(catalog_uuid).encode() else {
        panic!("store encode");
    };

    let Ok(priv_domain) = Domain::private_from_str("corp") else {
        panic!("priv domain");
    };
    let pub_token =
        issue_public_rw_token_with_writer(&issuer_key, &holder_key, now, b"closure-writer");

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![
        make_exposure(
            SurfaceKind::Oci,
            "heads/surface/oci",
            priv_domain.clone(),
            true,
        ),
        make_exposure(
            SurfaceKind::Actions,
            "heads/surface/actions",
            priv_domain,
            true,
        ),
    ];
    let Ok(service) = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xE3; 8], 1)),
    ) else {
        panic!("new svc");
    };
    let app = build_router(service);

    // 1. Exact `/v1/private` (without trailing slash) MUST carry `Cache-Control: private, no-store`.
    let Ok(exact_priv_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/private")
        .body(Body::empty())
    else {
        panic!("exact priv req");
    };
    let Ok(resp) = app.clone().oneshot(exact_priv_req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store"),
        "exact /v1/private must carry Cache-Control: private, no-store"
    );

    // 2. Private OCI and Actions exposures collapse unauthenticated errors to 404 + private, no-store.
    let Ok(oci_unauth) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v2/")
        .body(Body::empty())
    else {
        panic!("oci unauth");
    };
    let Ok(resp) = app.clone().oneshot(oci_unauth).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    let Ok(actions_unauth) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(b"{\"key\":\"k\",\"version\":\"v\"}".to_vec()))
    else {
        panic!("actions unauth");
    };
    let Ok(resp) = app.clone().oneshot(actions_unauth).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 3. Malformed `Terrane-Selector` on non-catalog `/v1/store` MUST NOT return 400.
    let Ok(store_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/store")
        .header(SELECTOR_HEADER, "!!!not-base64url!!!")
        .body(Body::empty())
    else {
        panic!("store req");
    };
    let Ok(resp) = app.clone().oneshot(store_req).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "malformed Terrane-Selector must be ignored on non-catalog /v1/store"
    );

    // 4. Malformed `Terrane-Selector` on a MISSING catalog key returns 400 (no 404 oracle)
    //    AND does NOT consume the caller's replay nonce!
    let target_cat = "/v1/public/catalog/demo/does-not-exist";
    let reused_nonce = [0x5Au8; 16];
    let mut bad_sel_req = make_signed_request(
        HttpMethod::GET,
        target_cat,
        Vec::new(),
        &pub_token,
        &holder_key,
        now,
        reused_nonce,
    );
    bad_sel_req.headers_mut().insert(
        SELECTOR_HEADER,
        axum::http::HeaderValue::from_static("!!!malformed-selector!!!"),
    );
    let Ok(resp) = app.clone().oneshot(bad_sel_req).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "authenticated malformed Terrane-Selector must return 400 even for missing keys"
    );

    // Reusing the exact same proof/nonce with no malformed selector must be accepted
    // (returning 404 for the missing key, proving the nonce was NOT burned on 400).
    let retry_req = make_signed_request(
        HttpMethod::GET,
        target_cat,
        Vec::new(),
        &pub_token,
        &holder_key,
        now,
        reused_nonce,
    );
    let Ok(resp) = app.clone().oneshot(retry_req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 5. `WireAdapter::closure_of` enforces `Domains.Sound` on `POST /v1/public/wal/<writer>`:
    //    an entry in `ns = "refs"` pointing to a missing object MUST be rejected, while
    //    pointing to a live object in `Domain::Public` MUST be accepted!
    let missing_commit = object_id(Kind::Commit, b"missing-commit-payload");
    let writer_id = b"closure-writer".to_vec();
    let bad_entry = WalEntry {
        ns: b"refs".to_vec(),
        key: b"heads/main".to_vec(),
        content_id: missing_commit,
        metadata: Vec::new(),
        attested_at: now,
        kind: EntryKind::Live,
    };
    let mut bad_hdr = SegmentHeader {
        catalog_id: catalog_uuid.to_vec(),
        domain: Domain::Public,
        writer_id: writer_id.clone(),
        seq: 1,
        prev_wal_hash: GENESIS_HASH,
        base_l1_epoch: 0,
        delta_packs: Vec::new(),
        token: pub_token.clone(),
        segment_merkle_root: merkle_root(std::slice::from_ref(&bad_entry))
            .unwrap_or_else(|e| panic!("merkle: {e}")),
        filter_summary: Vec::new(),
        signer: holder_key.verifying_key().to_bytes().to_vec(),
        caller_token: None,
        signature: Vec::new(),
    };
    let bad_pre = segment_preimage(&bad_hdr).unwrap_or_else(|e| panic!("pre: {e}"));
    bad_hdr.signature = holder_key.sign(&bad_pre).to_bytes().to_vec();
    let bad_seg_bytes = WalSegment {
        header: bad_hdr,
        entries: vec![bad_entry],
    }
    .encode()
    .unwrap_or_else(|e| panic!("encode bad seg: {e}"));

    let mut bad_wal_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/closure-writer",
        bad_seg_bytes,
        &pub_token,
        &holder_key,
        now,
        [0x61; 16],
    );
    bad_wal_req.headers_mut().insert(
        header::IF_NONE_MATCH,
        axum::http::HeaderValue::from_static("*"),
    );
    let Ok(resp) = app.clone().oneshot(bad_wal_req).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "WAL append in ns=refs pointing to missing object must be rejected by closure_of with 400"
    );

    // Upload a valid pack containing an empty tree node + signed commit in Domain::Public,
    // then append a `refs` WAL entry pointing to that commit -> MUST succeed!
    let token_id = pub_token
        .id()
        .unwrap_or_else(|e| panic!("pub token id: {e}"));
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "init");
    let put_pack_req = make_signed_request(
        HttpMethod::PUT,
        &format!("/v1/public/packs/{}", format_digest(&pack_id)),
        pack_bytes,
        &pub_token,
        &holder_key,
        now,
        [0x62; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let good_entry = WalEntry {
        ns: b"refs".to_vec(),
        key: b"heads/main".to_vec(),
        content_id: commit_id,
        metadata: Vec::new(),
        attested_at: now,
        kind: EntryKind::Live,
    };
    let mut good_hdr = SegmentHeader {
        catalog_id: catalog_uuid.to_vec(),
        domain: Domain::Public,
        writer_id,
        seq: 1,
        prev_wal_hash: GENESIS_HASH,
        base_l1_epoch: 0,
        delta_packs: Vec::new(),
        token: pub_token.clone(),
        segment_merkle_root: merkle_root(std::slice::from_ref(&good_entry))
            .unwrap_or_else(|e| panic!("merkle: {e}")),
        filter_summary: Vec::new(),
        signer: holder_key.verifying_key().to_bytes().to_vec(),
        caller_token: None,
        signature: Vec::new(),
    };
    let good_pre = segment_preimage(&good_hdr).unwrap_or_else(|e| panic!("pre: {e}"));
    good_hdr.signature = holder_key.sign(&good_pre).to_bytes().to_vec();
    let good_seg_bytes = WalSegment {
        header: good_hdr,
        entries: vec![good_entry],
    }
    .encode()
    .unwrap_or_else(|e| panic!("encode good seg: {e}"));

    let mut good_wal_req = make_signed_request(
        HttpMethod::POST,
        "/v1/public/wal/closure-writer",
        good_seg_bytes,
        &pub_token,
        &holder_key,
        now,
        [0x63; 16],
    );
    good_wal_req.headers_mut().insert(
        header::IF_NONE_MATCH,
        axum::http::HeaderValue::from_static("*"),
    );
    let Ok(resp) = app.oneshot(good_wal_req).await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "WAL append in ns=refs pointing to live public commit closure must succeed"
    );
}

/// Generates `len` deterministic pseudo-random (incompressible) bytes seeded by `seed`.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&val[..chunk.len()]);
    }
    out
}

#[tokio::test]
async fn zero_hydration_serves_all_four_surfaces_past_ten_x_lru_overflow_across_restart_and_refresh()
 {
    const LRU_CAP: usize = 512 * 1024; // 512 KiB tiny LRU
    const PAYLOAD_BYTES: usize = 1_600 * 1024; // 1.6 MiB per surface -> > 6.4 MiB (> 12x LRU!)

    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let issuer_key = SigningKey::from_bytes(&[0xC1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xC2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let store_bytes = StoreRecord::new([0xC0; 16])
        .encode()
        .unwrap_or_else(|e| panic!("store encode: {e}"));

    // 1. Nix fixture (> 1.6 MiB incompressible NAR)
    let nix_raw_file = pseudo_random_bytes(1, PAYLOAD_BYTES);
    let raw_nar = nar::encode(&Lit::File {
        executable: false,
        contents: nix_raw_file,
    });
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar))).unwrap_or_default();
    let zst_nar =
        zstd::stream::encode_all(raw_nar.as_slice(), 1).unwrap_or_else(|e| panic!("zstd: {e}"));
    let zst_hash = String::from_utf8(base32::encode(&sha256_hash(&zst_nar))).unwrap_or_default();
    let store_hash = "9rjj86a15146cq1d3qy068lml7n7ykzm";
    let narinfo_text = format!(
        "StorePath: /nix/store/{store_hash}-overflow-1.0\n\
         URL: nar/{zst_hash}.nar.zst\n\
         Compression: zstd\n\
         FileHash: sha256:{zst_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        zst_nar.len(),
        raw_nar.len(),
    );

    // 2. REAPI fixture (> 1.6 MiB incompressible CAS blob)
    let reapi_blob = pseudo_random_bytes(2, PAYLOAD_BYTES);
    let reapi_blob_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &reapi_blob));

    // 3. OCI fixture (> 1.6 MiB incompressible layer blob + manifest)
    let oci_blob = pseudo_random_bytes(3, PAYLOAD_BYTES);
    let oci_blob_digest = String::from_utf8(OciNames::digest_of(&oci_blob)).unwrap_or_default();
    let oci_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{oci_blob_digest}","size":{}}},"layers":[{{"digest":"{oci_blob_digest}","size":{}}}]}}"#,
        oci_blob.len(),
        oci_blob.len()
    );

    // 4. Actions fixture (> 1.6 MiB incompressible cache archive)
    let actions_version = "2222222222222222222222222222222222222222222222222222222222222222";
    let actions_key = "overflow-actions-v1";
    let actions_payload = pseudo_random_bytes(4, PAYLOAD_BYTES);

    let open_capped_fs = |nonce_byte: u8| {
        let path = tmp.path().to_path_buf();
        let store_bytes = store_bytes.clone();
        let issuer_pub = issuer_pub.clone();
        let token = token.clone();
        let holder_key = holder_key.clone();
        async move {
            let fs = FsStore::open(path).unwrap_or_else(|e| panic!("fs: {e}"));
            let nonces = Arc::new(CounterNonceSource::new([nonce_byte; 8], 1));
            let typed = TypedStore::open(DynStore(Arc::new(fs)), nonces.as_ref())
                .await
                .unwrap_or_else(|e| panic!("typed: {e}"));
            let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
            cfg.pack_cache_bytes = LRU_CAP;
            cfg.exposures = vec![
                make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true),
                make_exposure(
                    SurfaceKind::Reapi,
                    "heads/surface/reapi",
                    Domain::Public,
                    true,
                ),
                make_exposure(SurfaceKind::Oci, "heads/surface/oci", Domain::Public, true),
                make_exposure(
                    SurfaceKind::Actions,
                    "heads/surface/actions",
                    Domain::Public,
                    true,
                ),
            ];
            cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
            TerranedService::open(cfg, typed, Arc::new(ManualClock::new(now, now)), nonces)
                .await
                .unwrap_or_else(|e| panic!("open: {e}"))
        }
    };

    // Instance 1: populate > 6.4 MiB across all 4 surfaces.
    let main_pack_hex;
    let main_pack_bytes;
    {
        let svc1 = open_capped_fs(0xC3).await;
        let app1 = build_router(svc1);

        // Also upload one > 1 MiB raw /v1 pack to test direct pack streaming past LRU cap.
        let chunk_payload = pseudo_random_bytes(5, 1_100 * 1024);
        let chunk_id = object_id(Kind::Chunk, &chunk_payload);
        let pack = close_pack(vec![PackBody {
            kind: Kind::Chunk,
            id: chunk_id,
            codec: PackCodec::Raw,
            stored: chunk_payload,
        }])
        .unwrap_or_else(|| panic!("close_pack"));
        let pack_id = object_id(Kind::Pack, &pack);
        main_pack_hex = format_digest(&pack_id);
        main_pack_bytes = pack.clone();
        let resp = app1
            .clone()
            .oneshot(make_signed_request(
                HttpMethod::PUT,
                &format!("/v1/public/packs/{main_pack_hex}"),
                pack,
                &token,
                &holder_key,
                now,
                [10u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("put pack: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);

        // Nix
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::PUT,
                &format!("/nar/{zst_hash}.nar.zst"),
                None,
                zst_nar.clone(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [11u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("nix nar: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::PUT,
                &format!("/{store_hash}.narinfo"),
                None,
                narinfo_text.as_bytes().to_vec(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [12u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("nix narinfo: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);

        // REAPI
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
                Some("application/grpc"),
                encode_grpc_frame(&BatchUpdateBlobsRequest {
                    instance_name: String::new(),
                    requests: vec![BatchUpdateBlobsRequestEntry {
                        digest: Some(reapi_blob_d.clone()),
                        data: reapi_blob.clone(),
                        compressor: COMPRESSOR_IDENTITY,
                    }],
                    digest_function: DIGEST_FUNCTION_SHA256,
                }),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [13u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("reapi update: {e}"));
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        // OCI
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                &format!("/v2/org/overflow/blobs/uploads/?digest={oci_blob_digest}"),
                Some("application/octet-stream"),
                oci_blob.clone(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [14u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("oci blob: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::PUT,
                "/v2/org/overflow/manifests/latest",
                Some("application/vnd.oci.image.manifest.v1+json"),
                oci_manifest.as_bytes().to_vec(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [15u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("oci manifest: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);

        // Actions
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
                Some("application/json"),
                serde_json::to_vec(&serde_json::json!({
                    "key": actions_key,
                    "version": actions_version,
                }))
                .unwrap_or_default(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [16u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("actions create: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);
        let create_body = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        let create_json: serde_json::Value =
            serde_json::from_slice(&create_body).unwrap_or_else(|e| panic!("json: {e}"));
        let upload_url = create_json["signed_upload_url"]
            .as_str()
            .unwrap_or_else(|| panic!("signed_upload_url"));
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::PUT,
                upload_url,
                None,
                actions_payload.clone(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [17u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("actions put: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
                Some("application/json"),
                serde_json::to_vec(&serde_json::json!({
                    "key": actions_key,
                    "version": actions_version,
                    "size_bytes": actions_payload.len(),
                }))
                .unwrap_or_default(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [18u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("actions finalize: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Instance 2: restart & refresh with tiny 512 KiB LRU (> 12x smaller than stored packs!).
    let svc2 = open_capped_fs(0xC4).await;
    svc2.refresh_from_store()
        .await
        .unwrap_or_else(|e| panic!("refresh: {e}"));

    // Zero eager pack downloads on open/refresh!
    assert_eq!(
        svc2.pack_cache_bytes(),
        0,
        "startup and refresh_from_store must NOT eagerly download .pack payloads into RAM"
    );
    assert_eq!(
        svc2.object_cache_bytes(),
        0,
        "startup and refresh_from_store must NOT eagerly hydrate decoded objects into RAM"
    );

    let app2 = build_router(svc2.clone());

    // Read every single artifact back twice (verifying evictions fall back cleanly with zero 404s!).
    for pass in 0..2u8 {
        // 0. /v1 pack GET
        let resp = app2
            .clone()
            .oneshot(make_signed_request(
                HttpMethod::GET,
                &format!("/v1/public/packs/{main_pack_hex}"),
                Vec::new(),
                &token,
                &holder_key,
                now,
                [40u8 + pass; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("wire get: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} wire pack GET");
        let got_pack = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        assert_eq!(got_pack.as_ref(), main_pack_bytes.as_slice());

        // 1. Nix narinfo + streaming zstd NAR
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::GET)
                    .uri(format!("/{store_hash}.narinfo"))
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("nix info: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} nix narinfo");
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::GET)
                    .uri(format!("/nar/{nar_hash}.nar"))
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("nix nar: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} nix nar");
        let got_raw_nar = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        assert_eq!(got_raw_nar.as_ref(), raw_nar.as_slice());

        // 2. REAPI BatchReadBlobs + ByteStream/Read
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::POST)
                    .uri(
                        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
                    )
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .body(Body::from(encode_grpc_frame(&BatchReadBlobsRequest {
                        instance_name: String::new(),
                        digests: vec![reapi_blob_d.clone()],
                        acceptable_compressors: Vec::new(),
                        digest_function: DIGEST_FUNCTION_SHA256,
                    })))
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("reapi batch read: {e}"));
        let (st, raw) = grpc_status_and_body(resp).await;
        assert_eq!(st.as_deref(), Some("0"), "pass {pass} reapi batch read");
        let frames = decode_grpc_frames(&raw).unwrap_or_else(|e| panic!("frames: {e}"));
        let br = BatchReadBlobsResponse::decode(frames[0]).unwrap_or_else(|e| panic!("dec: {e}"));
        assert_eq!(br.responses[0].data, reapi_blob);

        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::POST)
                    .uri("/google.bytestream.ByteStream/Read")
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .body(Body::from(encode_grpc_frame(&ReadRequest {
                        resource_name: format!(
                            "blobs/{}/{}",
                            reapi_blob_d.hash, reapi_blob_d.size_bytes
                        ),
                        read_offset: 0,
                        read_limit: 0,
                    })))
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("bytestream read: {e}"));
        let (st, raw) = grpc_status_and_body(resp).await;
        assert_eq!(st.as_deref(), Some("0"), "pass {pass} bytestream read");
        let frames = decode_grpc_frames(&raw).unwrap_or_else(|e| panic!("frames: {e}"));
        let mut streamed = Vec::with_capacity(reapi_blob.len());
        for f in frames {
            let rr = ReadResponse::decode(f).unwrap_or_else(|e| panic!("rr: {e}"));
            streamed.extend_from_slice(&rr.data);
        }
        assert_eq!(streamed, reapi_blob);

        // 3. OCI blob + tagged manifest
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::GET)
                    .uri(format!("/v2/org/overflow/blobs/{oci_blob_digest}"))
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("oci blob get: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} oci blob");
        let got_oci = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        assert_eq!(got_oci.as_ref(), oci_blob.as_slice());

        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::GET)
                    .uri("/v2/org/overflow/manifests/latest")
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("oci manifest get: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} oci manifest");

        // 4. Actions download URL + streaming archive GET
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::POST)
                    .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "key": actions_key,
                            "restore_keys": [],
                            "version": actions_version,
                        }))
                        .unwrap_or_default(),
                    ))
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("actions url: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} actions url");
        let url_body = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        let url_json: serde_json::Value =
            serde_json::from_slice(&url_body).unwrap_or_else(|e| panic!("json: {e}"));
        let dl_url = url_json["signed_download_url"]
            .as_str()
            .unwrap_or_else(|| panic!("signed_download_url"));
        let resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::GET)
                    .uri(dl_url)
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("actions dl: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "pass {pass} actions dl");
        let got_act = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        assert_eq!(got_act.as_ref(), actions_payload.as_slice());

        // Caches MUST remain strictly within the 512 KiB budget at all times!
        assert!(
            svc2.pack_cache_bytes() <= LRU_CAP,
            "pack_cache_bytes {} exceeded budget {}",
            svc2.pack_cache_bytes(),
            LRU_CAP
        );
        assert!(
            svc2.object_cache_bytes() <= LRU_CAP,
            "object_cache_bytes {} exceeded budget {}",
            svc2.object_cache_bytes(),
            LRU_CAP
        );
    }
}

/// Counting [`ObjectStore`] wrapper verifying `--read-only` / `OpenMode::ReadOnly`
/// issues ZERO mutating object-store operations (`create`, `swap`, `delete`).
struct CountingStore<B> {
    inner: B,
    creates: std::sync::atomic::AtomicUsize,
    swaps: std::sync::atomic::AtomicUsize,
    deletes: std::sync::atomic::AtomicUsize,
}

impl<B> CountingStore<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            creates: std::sync::atomic::AtomicUsize::new(0),
            swaps: std::sync::atomic::AtomicUsize::new(0),
            deletes: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn write_ops(&self) -> usize {
        use std::sync::atomic::Ordering;
        self.creates.load(Ordering::Relaxed)
            + self.swaps.load(Ordering::Relaxed)
            + self.deletes.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl<B: ObjectStore> ObjectStore for CountingStore<B> {
    async fn head(
        &self,
        key: &str,
    ) -> Result<Option<terrane_store::model::HeadResult>, terrane_store::error::StoreError> {
        self.inner.head(key).await
    }

    async fn get(
        &self,
        key: &str,
    ) -> Result<Option<terrane_store::model::GetResult>, terrane_store::error::StoreError> {
        self.inner.get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, terrane_store::error::StoreError> {
        self.inner.get_range(key, offset, len).await
    }

    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<terrane_store::model::ListEntry>, terrane_store::error::StoreError> {
        self.inner.list_prefix(prefix).await
    }

    async fn create(
        &self,
        key: &str,
        value: Bytes,
    ) -> Result<terrane_store::model::CreateOutcome, terrane_store::error::StoreError> {
        self.creates
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        if_etag: &str,
        value: Bytes,
    ) -> Result<terrane_store::model::SwapOutcome, terrane_store::error::StoreError> {
        self.swaps
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.swap(key, if_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, terrane_store::error::StoreError> {
        self.deletes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.delete(key).await
    }
}

#[tokio::test]
async fn read_only_mode_opens_with_zero_write_probes_and_rejects_all_mutations() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let issuer_key = SigningKey::from_bytes(&[0xD1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xD2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let store_bytes = StoreRecord::new([0xD0; 16])
        .encode()
        .unwrap_or_else(|e| panic!("store encode: {e}"));

    // 1. Pre-seed one pack and one REAPI blob using a writable writer instance.
    let reapi_blob = b"zonal-read-only-cas-blob".to_vec();
    let reapi_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &reapi_blob));
    let pack_hex;
    {
        let svc_w = open_fs_service(
            tmp.path(),
            store_bytes.clone(),
            issuer_pub.clone(),
            &token,
            &holder_key,
            now,
            [0xD3; 8],
        )
        .await;
        let app_w = build_router(svc_w);
        let chunk_id = object_id(Kind::Chunk, b"ro-chunk");
        let pack = close_pack(vec![PackBody {
            kind: Kind::Chunk,
            id: chunk_id,
            codec: PackCodec::Raw,
            stored: b"ro-chunk".to_vec(),
        }])
        .unwrap_or_else(|| panic!("pack"));
        pack_hex = format_digest(&object_id(Kind::Pack, &pack));
        let resp = app_w
            .clone()
            .oneshot(make_signed_request(
                HttpMethod::PUT,
                &format!("/v1/public/packs/{pack_hex}"),
                pack,
                &token,
                &holder_key,
                now,
                [20u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("put pack: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = app_w
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
                Some("application/grpc"),
                encode_grpc_frame(&BatchUpdateBlobsRequest {
                    instance_name: String::new(),
                    requests: vec![BatchUpdateBlobsRequestEntry {
                        digest: Some(reapi_d.clone()),
                        data: reapi_blob.clone(),
                        compressor: COMPRESSOR_IDENTITY,
                    }],
                    digest_function: DIGEST_FUNCTION_SHA256,
                }),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [21u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("put blob: {e}"));
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    }

    // 2. Open zonal read-only reader wrapped in `CountingStore`.
    let fs_ro = FsStore::open(tmp.path()).unwrap_or_else(|e| panic!("fs ro: {e}"));
    let counting = Arc::new(CountingStore::new(fs_ro));
    let dyn_store = DynStore(Arc::clone(&counting) as Arc<dyn ObjectStore>);
    let typed_ro = TypedStore::open_read_only(dyn_store);
    assert_eq!(
        counting.write_ops(),
        0,
        "TypedStore::open_read_only MUST issue zero write probes"
    );

    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.read_only = true;
    cfg.writable = false;
    cfg.exposures = vec![
        make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true),
        make_exposure(
            SurfaceKind::Reapi,
            "heads/surface/reapi",
            Domain::Public,
            true,
        ),
        make_exposure(SurfaceKind::Oci, "heads/surface/oci", Domain::Public, true),
        make_exposure(
            SurfaceKind::Actions,
            "heads/surface/actions",
            Domain::Public,
            true,
        ),
    ];
    let svc_ro = TerranedService::open(
        cfg,
        typed_ro,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xD4; 8], 1)),
    )
    .await
    .unwrap_or_else(|e| panic!("open ro: {e}"));
    svc_ro
        .refresh_from_store()
        .await
        .unwrap_or_else(|e| panic!("refresh ro: {e}"));
    assert_eq!(
        counting.write_ops(),
        0,
        "TerranedService::open + refresh_from_store in read-only mode MUST issue zero write ops"
    );

    let app_ro = build_router(svc_ro);

    // Reads succeed!
    let resp = app_ro
        .clone()
        .oneshot(make_signed_request(
            HttpMethod::GET,
            &format!("/v1/public/packs/{pack_hex}"),
            Vec::new(),
            &token,
            &holder_key,
            now,
            [26u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("get pack: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app_ro
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&BatchReadBlobsRequest {
                    instance_name: String::new(),
                    digests: vec![reapi_d.clone()],
                    acceptable_compressors: Vec::new(),
                    digest_function: DIGEST_FUNCTION_SHA256,
                })))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("batch read: {e}"));
    let (st, raw) = grpc_status_and_body(resp).await;
    assert_eq!(st.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&raw).unwrap_or_else(|e| panic!("frames: {e}"));
    let br = BatchReadBlobsResponse::decode(frames[0]).unwrap_or_else(|e| panic!("dec: {e}"));
    assert_eq!(br.responses[0].data, reapi_blob);

    // Mutations MUST be rejected cleanly with zero backing-store writes!
    let deny_pack_hex = format_digest(&object_id(Kind::Pack, b"denied"));
    let resp = app_ro
        .clone()
        .oneshot(make_signed_request(
            HttpMethod::PUT,
            &format!("/v1/public/packs/{deny_pack_hex}"),
            b"denied".to_vec(),
            &token,
            &holder_key,
            now,
            [22u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("mut pack: {e}"));
    assert!(
        resp.status() == StatusCode::FORBIDDEN || resp.status() == StatusCode::METHOD_NOT_ALLOWED,
        "read-only /v1 PUT pack must be rejected, got {}",
        resp.status()
    );

    let resp = app_ro
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            Some("application/grpc"),
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(reapi_d),
                    data: reapi_blob,
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [23u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("mut reapi: {e}"));
    assert_eq!(
        grpc_status_of(resp).await.as_deref(),
        Some("7"),
        "read-only REAPI BatchUpdateBlobs must return PERMISSION_DENIED (7)"
    );

    let resp = app_ro
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/v2/org/app/blobs/uploads/",
            None,
            Vec::new(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [24u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("mut oci: {e}"));
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app_ro
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
            Some("application/json"),
            serde_json::to_vec(&serde_json::json!({
                "key": "ro-deny",
                "version": "3333333333333333333333333333333333333333333333333333333333333333",
            }))
            .unwrap_or_default(),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [25u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("mut actions: {e}"));
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        counting.write_ops(),
        0,
        "read-only gateway MUST perform zero mutating object-store operations"
    );
}

#[tokio::test]
async fn tls_hot_reload_readyz_draining_metrics_and_disk_staging_across_restart() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));

    // 1. Live TLS hot-reload (ReloadableTlsAcceptor): valid swap + corrupt PEM fails closed.
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .unwrap_or_else(|e| panic!("rcgen1: {e}"));
    std::fs::write(&cert_path, cert1.cert.pem()).unwrap_or_else(|e| panic!("write c1: {e}"));
    std::fs::write(&key_path, cert1.signing_key.serialize_pem())
        .unwrap_or_else(|e| panic!("write k1: {e}"));

    let reloadable = terraned::ReloadableTlsAcceptor::load(cert_path.clone(), key_path.clone())
        .unwrap_or_else(|e| panic!("load tls: {e}"));
    let cert2 = rcgen::generate_simple_self_signed(vec!["terrane.local".to_owned()])
        .unwrap_or_else(|e| panic!("rcgen2: {e}"));
    std::fs::write(&cert_path, cert2.cert.pem()).unwrap_or_else(|e| panic!("write c2: {e}"));
    std::fs::write(&key_path, cert2.signing_key.serialize_pem())
        .unwrap_or_else(|e| panic!("write k2: {e}"));
    assert!(
        reloadable.reload().is_ok(),
        "valid rotated TLS cert/key must hot-reload cleanly"
    );

    std::fs::write(&cert_path, b"not-a-valid-pem").unwrap_or_else(|e| panic!("write bad: {e}"));
    assert!(
        reloadable.reload().is_err(),
        "corrupt PEM reload must fail closed while preserving the previous acceptor"
    );
    let _still_valid = reloadable.current();

    // 2. Disk-backed staging across restart + /readyz draining + expanded /metrics.
    let store_dir = tmp.path().join("store");
    let staging_dir = tmp.path().join("staging");
    let issuer_key = SigningKey::from_bytes(&[0xE1; 32]);
    let holder_key = SigningKey::from_bytes(&[0xE2; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = SystemClock.realtime_secs();
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let store_bytes = StoreRecord::new([0xE0; 16])
        .encode()
        .unwrap_or_else(|e| panic!("store: {e}"));

    let open_staged_svc = |nonce_b: u8| {
        let sdir = store_dir.clone();
        let stdir = staging_dir.clone();
        let sb = store_bytes.clone();
        let ip = issuer_pub.clone();
        let tok = token.clone();
        let hk = holder_key.clone();
        async move {
            let fs = FsStore::open(sdir).unwrap_or_else(|e| panic!("fs: {e}"));
            let nonces = Arc::new(CounterNonceSource::new([nonce_b; 8], 1));
            let typed = TypedStore::open(DynStore(Arc::new(fs)), nonces.as_ref())
                .await
                .unwrap_or_else(|e| panic!("typed: {e}"));
            let mut cfg = TerranedConfig::new(sb, vec![ip]);
            cfg.staging_dir = Some(stdir);
            cfg.exposures = vec![make_exposure(
                SurfaceKind::Oci,
                "heads/surface/oci",
                Domain::Public,
                true,
            )];
            cfg.exposure_bundles = all_surface_bundles(&tok, &hk);
            TerranedService::open(cfg, typed, Arc::new(ManualClock::new(now, now)), nonces)
                .await
                .unwrap_or_else(|e| panic!("open: {e}"))
        }
    };

    let part1 = b"staged-chunk-one-".to_vec();
    let part2 = b"staged-chunk-two".to_vec();
    let mut full_blob = part1.clone();
    full_blob.extend_from_slice(&part2);
    let full_digest = String::from_utf8(OciNames::digest_of(&full_blob)).unwrap_or_default();

    // Instance 1: POST upload session + PATCH first chunk, then shut down!
    let upload_loc;
    {
        let svc1 = open_staged_svc(0xE3).await;
        let app1 = build_router(svc1);
        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::POST,
                "/v2/org/staged/blobs/uploads/",
                None,
                Vec::new(),
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [30u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("post: {e}"));
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        upload_loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("missing location"))
            .to_owned();

        let resp = app1
            .clone()
            .oneshot(make_signed_surface_request(
                HttpMethod::PATCH,
                &upload_loc,
                Some("application/octet-stream"),
                part1,
                &token,
                &holder_key,
                Verb::Commit,
                now,
                [31u8; 16],
            ))
            .await
            .unwrap_or_else(|e| panic!("patch: {e}"));
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    // Instance 2: restart with the same `staging_dir` and finalize with PUT!
    let svc2 = open_staged_svc(0xE4).await;
    let app2 = build_router(svc2.clone());
    let put_uri = format!("{upload_loc}?digest={full_digest}");
    let resp = app2
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::PUT,
            &put_uri,
            Some("application/octet-stream"),
            part2,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [32u8; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("put: {e}"));
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "disk-backed OCI chunked upload session must survive daemon restart"
    );

    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/v2/org/staged/blobs/{full_digest}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let got = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(got.as_ref(), full_blob.as_slice());

    // /readyz -> 200 when ready, 503 when draining!
    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("readyz 1: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);

    svc2.set_ready(false);
    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("readyz 2: {e}"));
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // /metrics exposes expanded PR 4 observability series.
    let resp = app2
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("metrics: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes()
            .to_vec(),
    )
    .unwrap_or_default();
    for expected in [
        "terrane_http_responses_total{class=\"2xx\"}",
        "terrane_http_responses_total{class=\"4xx\"}",
        "terrane_http_responses_total{class=\"5xx\"}",
        "terrane_auth_rejections_total",
        "terrane_replay_rejections_total",
        "terrane_store_refresh_errors_total",
        "terrane_wal_publish_retries_total",
        "terrane_active_connections",
        "terrane_pack_cache_hits_total",
        "terrane_pack_cache_misses_total",
        "terrane_pack_cache_bytes",
        "terrane_replay_cache_entries",
        "terrane_access_touches_dropped_total",
    ] {
        assert!(
            metrics_text.contains(expected),
            "expected Prometheus metric `{expected}` in /metrics output:\n{metrics_text}"
        );
    }
}

fn issue_pr6_token(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    domain: Domain,
    expiry: u64,
) -> Token {
    let pattern = Pattern::parse(b"**").unwrap_or_else(|| panic!("pattern"));
    issue_token_ed25519(
        issuer_key,
        RootBlock {
            subject: b"pr6-test".to_vec(),
            grants: vec![Grant {
                domain,
                pattern,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry,
            holder: holder_key.verifying_key().to_bytes().to_vec(),
            claims: vec![(b"writer_id".to_vec(), b"pr6-w1".to_vec())],
        },
    )
    .unwrap_or_else(|e| panic!("issue token: {e}"))
}

#[tokio::test]
async fn pr6_nix_zstd_narinfo_realisations_logs_and_loopback_sidecar() {
    use std::io::Write as _;

    // Non-loopback bind addresses must be rejected fail-closed.
    assert!(validate_loopback_socket_addr("0.0.0.0:8090").is_err());
    assert!(validate_loopback_socket_addr("10.0.0.1:8090").is_err());
    assert!(validate_loopback_socket_addr("[::]:8090").is_err());
    assert!(validate_loopback_socket_addr("127.0.0.1:0").is_ok());

    let dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let issuer_key = SigningKey::from_bytes(&[0x71; 32]);
    let holder_key = SigningKey::from_bytes(&[0x72; 32]);
    let now = SystemClock.realtime_secs();
    let token = issue_pr6_token(&issuer_key, &holder_key, Domain::Public, now + 86_400);

    let open_svc = |seed: u8| {
        let store_path = dir.path().to_path_buf();
        let issuer_pk = issuer_key.verifying_key().to_bytes().to_vec();
        let bundles = all_surface_bundles(&token, &holder_key);
        async move {
            let fs_store = FsStore::open(&store_path).unwrap_or_else(|e| panic!("fs: {e}"));
            let nonces = Arc::new(CounterNonceSource::new([seed; 8], 1));
            let typed =
                TypedStore::open_create_only(DynStore(Arc::new(fs_store)), "", nonces.as_ref())
                    .await
                    .unwrap_or_else(|e| panic!("typed: {e}"));
            let mut cfg = TerranedConfig::new(
                StoreRecord::new([0x71; 16])
                    .encode()
                    .unwrap_or_else(|e| panic!("store record: {e}")),
                vec![issuer_pk],
            );
            cfg.exposures = vec![make_exposure(
                SurfaceKind::Nix,
                "heads/surface/nix",
                Domain::Public,
                true,
            )];
            cfg.exposure_bundles = bundles;
            TerranedService::open(cfg, typed, Arc::new(ManualClock::new(now, now)), nonces)
                .await
                .unwrap_or_else(|e| panic!("open service: {e}"))
        }
    };

    let svc = open_svc(0x11).await;

    // Bind a real TCP loopback Nix sidecar listener on 127.0.0.1:0.
    let listener = bind_loopback_nix_listener("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind loopback nix: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local addr: {e}"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let serve_handle = tokio::spawn(serve_loopback_nix(listener, svc.clone(), shutdown_rx));

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|e| panic!("reqwest client: {e}"));
    let base = format!("http://{addr}");

    // 1. Stock unauthenticated GET /nix-cache-info works on loopback listener,
    //    while non-Nix /v1/* routes are rejected with 404.
    let info_resp = client
        .get(format!("{base}/nix-cache-info"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("nix-cache-info: {e}"));
    assert_eq!(info_resp.status(), StatusCode::OK);
    let wire_resp = client
        .get(format!("{base}/v1/public/heads"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("wire blocked: {e}"));
    assert_eq!(wire_resp.status(), StatusCode::NOT_FOUND);

    // 2. Upload a highly compressible NAR + narinfo with ZERO auth headers via loopback sidecar.
    let raw_nar = nar::encode(&Lit::File {
        executable: false,
        contents: b"compressible-nix-payload-repeated-".repeat(200),
    });
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar)))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    let store_hash = "00000000000000000000000000000007";
    let mut zst_enc =
        zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap_or_else(|e| panic!("zstd: {e}"));
    zst_enc
        .write_all(&raw_nar)
        .unwrap_or_else(|e| panic!("zstd write: {e}"));
    let uploaded_zst = zst_enc
        .finish()
        .unwrap_or_else(|e| panic!("zstd finish: {e}"));
    let uploaded_zst_hash = String::from_utf8(base32::encode(&sha256_hash(&uploaded_zst)))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    let narinfo_body = format!(
        "StorePath: /nix/store/{store_hash}-zstd-demo\n\
         URL: nar/{uploaded_zst_hash}.nar.zst\n\
         Compression: zstd\n\
         FileHash: sha256:{uploaded_zst_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        uploaded_zst.len(),
        raw_nar.len()
    );

    let put_nar = client
        .put(format!("{base}/nar/{uploaded_zst_hash}.nar.zst"))
        .body(uploaded_zst)
        .send()
        .await
        .unwrap_or_else(|e| panic!("put nar.zst: {e}"));
    assert_eq!(put_nar.status(), StatusCode::OK);

    let put_info = client
        .put(format!("{base}/{store_hash}.narinfo"))
        .body(narinfo_body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("put narinfo: {e}"));
    assert_eq!(put_info.status(), StatusCode::OK);

    // 3. GET /<hash>.narinfo must advertise `Compression: zstd`, `URL: nar/<hash>.nar.zst`,
    //    `FileHash`, and `FileSize` matching GET/HEAD /nar/<hash>.nar.zst!
    let get_info = client
        .get(format!("{base}/{store_hash}.narinfo"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("get narinfo: {e}"));
    assert_eq!(get_info.status(), StatusCode::OK);
    let served_info = get_info
        .text()
        .await
        .unwrap_or_else(|e| panic!("info text: {e}"));
    assert!(
        served_info.contains("Compression: zstd\n"),
        "expected Compression: zstd in narinfo:\n{served_info}"
    );
    assert!(
        served_info.contains(&format!("URL: nar/{nar_hash}.nar.zst\n")),
        "expected .nar.zst URL in narinfo:\n{served_info}"
    );
    let advertised_file_hash = served_info
        .lines()
        .find_map(|l| l.strip_prefix("FileHash: sha256:"))
        .unwrap_or_else(|| panic!("missing FileHash in narinfo:\n{served_info}"));
    let advertised_file_size: u64 = served_info
        .lines()
        .find_map(|l| l.strip_prefix("FileSize: "))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing FileSize in narinfo:\n{served_info}"));
    assert!(
        advertised_file_size < raw_nar.len() as u64,
        "zstd FileSize ({advertised_file_size}) should be smaller than uncompressed NAR ({})",
        raw_nar.len()
    );

    let head_zst = client
        .head(format!("{base}/nar/{nar_hash}.nar.zst"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("head nar.zst: {e}"));
    assert_eq!(head_zst.status(), StatusCode::OK);
    assert_eq!(
        head_zst
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(advertised_file_size.to_string().as_str())
    );

    let get_zst = client
        .get(format!("{base}/nar/{nar_hash}.nar.zst"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("get nar.zst: {e}"));
    assert_eq!(get_zst.status(), StatusCode::OK);
    let served_zst = get_zst
        .bytes()
        .await
        .unwrap_or_else(|e| panic!("zst bytes: {e}"));
    assert_eq!(served_zst.len() as u64, advertised_file_size);
    let actual_zst_hash = String::from_utf8(base32::encode(&sha256_hash(&served_zst)))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    assert_eq!(actual_zst_hash, advertised_file_hash);
    let decoded_nar =
        zstd::stream::decode_all(Cursor::new(&served_zst)).unwrap_or_else(|e| panic!("dec: {e}"));
    assert_eq!(decoded_nar, raw_nar);

    // Uncompressed `/nar/<hash>.nar` fallback remains intact.
    let get_raw = client
        .get(format!("{base}/nar/{nar_hash}.nar"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("get raw nar: {e}"));
    assert_eq!(get_raw.status(), StatusCode::OK);
    assert_eq!(
        get_raw
            .bytes()
            .await
            .unwrap_or_else(|e| panic!("raw bytes: {e}"))
            .as_ref(),
        raw_nar.as_slice()
    );

    // 4. `/realisations/<drv-output-id>.doi` and `/log/<drv-name>.drv` round-trip.
    let drv_output_id =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!out";
    let doi_json = br#"{"id":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!out","outPath":"/nix/store/00000000000000000000000000000007-zstd-demo","signatures":[]}"#;
    let put_doi = client
        .put(format!("{base}/realisations/{drv_output_id}.doi"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(doi_json.to_vec())
        .send()
        .await
        .unwrap_or_else(|e| panic!("put doi: {e}"));
    assert_eq!(put_doi.status(), StatusCode::OK);

    let log_name = "00000000000000000000000000000007-zstd-demo.drv";
    let log_bytes = b"building derivation...\nfinished ok\n".to_vec();
    let put_log = client
        .put(format!("{base}/log/{log_name}"))
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_ENCODING, "br")
        .body(log_bytes.clone())
        .send()
        .await
        .unwrap_or_else(|e| panic!("put log: {e}"));
    assert_eq!(put_log.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    let _ = serve_handle.await;

    // 5. Reopen from FsStore and verify realisations + logs + zstd narinfo survived restart!
    let svc2 = open_svc(0x22).await;
    let app2 = build_router(svc2);

    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/realisations/{drv_output_id}.doi"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get doi: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let got_doi = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(got_doi.as_ref(), doi_json.as_slice());

    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/log/{log_name}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get log: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("br")
    );
    let got_log = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(got_log.as_ref(), log_bytes.as_slice());
}

#[tokio::test]
async fn pr6_reapi_get_tree_inline_action_result_grpc_encoding_and_streaming_write() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    let issuer_key = SigningKey::from_bytes(&[0x73; 32]);
    let holder_key = SigningKey::from_bytes(&[0x74; 32]);
    let now = 1_700_051_000u64;
    let token = issue_pr6_token(&issuer_key, &holder_key, Domain::Public, now + 86_400);

    let mut cfg = TerranedConfig::new(
        StoreRecord::new([0x73; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Reapi,
        "heads/surface/reapi",
        Domain::Public,
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x33; 8], 1)),
    )
    .unwrap_or_else(|e| panic!("service: {e}"));
    let app = build_router(svc);

    let make_proto_digest = |data: &[u8]| -> ProtoDigest {
        ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, data))
    };

    // Build a diamond Directory tree:
    //   root -> child_a -> leaf
    //        -> child_b -> leaf
    let leaf_dir = Directory {
        files: vec![FileNode {
            name: "leaf.txt".to_owned(),
            digest: Some(make_proto_digest(b"leaf-content")),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let leaf_bytes = leaf_dir.encode_to_vec();
    let leaf_digest = make_proto_digest(&leaf_bytes);

    let child_a = Directory {
        files: Vec::new(),
        directories: vec![DirectoryNode {
            name: "shared".to_owned(),
            digest: Some(leaf_digest.clone()),
        }],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let child_a_bytes = child_a.encode_to_vec();
    let child_a_digest = make_proto_digest(&child_a_bytes);

    let child_b = Directory {
        files: vec![FileNode {
            name: "b.txt".to_owned(),
            digest: Some(make_proto_digest(b"b-content")),
            is_executable: false,
            node_properties: None,
        }],
        directories: vec![DirectoryNode {
            name: "shared".to_owned(),
            digest: Some(leaf_digest.clone()),
        }],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let child_b_bytes = child_b.encode_to_vec();
    let child_b_digest = make_proto_digest(&child_b_bytes);

    let root_dir = Directory {
        files: Vec::new(),
        directories: vec![
            DirectoryNode {
                name: "a".to_owned(),
                digest: Some(child_a_digest.clone()),
            },
            DirectoryNode {
                name: "b".to_owned(),
                digest: Some(child_b_digest.clone()),
            },
        ],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let root_bytes = root_dir.encode_to_vec();
    let root_digest = make_proto_digest(&root_bytes);

    // 1. Upload `root_bytes` via streaming multi-frame uncompressed ByteStream/Write.
    let split = root_bytes.len() / 2;
    let resource_raw = format!(
        "public/uploads/u-stream-raw/blobs/{}/{}",
        root_digest.hash, root_digest.size_bytes
    );
    let mut frames_raw = encode_grpc_frame(&WriteRequest {
        resource_name: resource_raw,
        write_offset: 0,
        finish_write: false,
        data: root_bytes[..split].to_vec(),
    });
    frames_raw.extend_from_slice(&encode_grpc_frame(&WriteRequest {
        resource_name: String::new(),
        write_offset: split as i64,
        finish_write: true,
        data: root_bytes[split..].to_vec(),
    }));
    let resp = app
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/google.bytestream.ByteStream/Write",
            Some("application/grpc"),
            frames_raw,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [0x01; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("bs write raw: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 2. Upload `child_a_bytes` via streaming multi-frame zstd-compressed ByteStream/Write!
    let mut zst_enc =
        zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap_or_else(|e| panic!("zstd: {e}"));
    zst_enc
        .write_all(&child_a_bytes)
        .unwrap_or_else(|e| panic!("zstd write: {e}"));
    let child_a_zst = zst_enc
        .finish()
        .unwrap_or_else(|e| panic!("zstd finish: {e}"));
    let zsplit = child_a_zst.len() / 2;
    let resource_zst = format!(
        "public/uploads/u-stream-zst/compressed-blobs/zstd/{}/{}",
        child_a_digest.hash, child_a_digest.size_bytes
    );
    let mut frames_zst = encode_grpc_frame(&WriteRequest {
        resource_name: resource_zst,
        write_offset: 0,
        finish_write: false,
        data: child_a_zst[..zsplit].to_vec(),
    });
    frames_zst.extend_from_slice(&encode_grpc_frame(&WriteRequest {
        resource_name: String::new(),
        write_offset: zsplit as i64,
        finish_write: true,
        data: child_a_zst[zsplit..].to_vec(),
    }));
    let resp = app
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/google.bytestream.ByteStream/Write",
            Some("application/grpc"),
            frames_zst,
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [0x02; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("bs write zst: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 3. Upload remaining directories and action outputs using `grpc-encoding: gzip` frame compression!
    let stdout_bytes = b"build stdout output\n".to_vec();
    let stderr_bytes = b"build stderr warning\n".to_vec();
    let out_a_bytes = b"inline file a content".to_vec();
    let out_b_bytes = b"not-inlined file b content".to_vec();
    let stdout_digest = make_proto_digest(&stdout_bytes);
    let stderr_digest = make_proto_digest(&stderr_bytes);
    let out_a_digest = make_proto_digest(&out_a_bytes);
    let out_b_digest = make_proto_digest(&out_b_bytes);

    let batch_req = BatchUpdateBlobsRequest {
        instance_name: "public".to_owned(),
        requests: vec![
            BatchUpdateBlobsRequestEntry {
                digest: Some(child_b_digest),
                data: child_b_bytes,
                compressor: COMPRESSOR_IDENTITY,
            },
            BatchUpdateBlobsRequestEntry {
                digest: Some(leaf_digest.clone()),
                data: leaf_bytes,
                compressor: COMPRESSOR_IDENTITY,
            },
            BatchUpdateBlobsRequestEntry {
                digest: Some(stdout_digest.clone()),
                data: stdout_bytes.clone(),
                compressor: COMPRESSOR_IDENTITY,
            },
            BatchUpdateBlobsRequestEntry {
                digest: Some(stderr_digest.clone()),
                data: stderr_bytes.clone(),
                compressor: COMPRESSOR_IDENTITY,
            },
            BatchUpdateBlobsRequestEntry {
                digest: Some(out_a_digest.clone()),
                data: out_a_bytes.clone(),
                compressor: COMPRESSOR_IDENTITY,
            },
            BatchUpdateBlobsRequestEntry {
                digest: Some(out_b_digest.clone()),
                data: out_b_bytes.clone(),
                compressor: COMPRESSOR_IDENTITY,
            },
        ],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&batch_req.encode_to_vec())
        .unwrap_or_else(|e| panic!("gzip: {e}"));
    let gz_payload = gz.finish().unwrap_or_else(|e| panic!("gzip finish: {e}"));
    let mut gz_frame = Vec::with_capacity(5 + gz_payload.len());
    gz_frame.push(1u8); // compressed flag = 1
    gz_frame.extend_from_slice(&(gz_payload.len() as u32).to_be_bytes());
    gz_frame.extend_from_slice(&gz_payload);

    let mut req = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        gz_frame,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [0x03; 16],
    );
    req.headers_mut().insert(
        axum::http::HeaderName::from_static("grpc-encoding"),
        axum::http::HeaderValue::from_static("gzip"),
    );
    let resp = app
        .clone()
        .oneshot(req)
        .await
        .unwrap_or_else(|e| panic!("gzip batch update: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 4. Test `grpc-encoding: zstd` on `FindMissingBlobs`.
    let fmb_req = FindMissingBlobsRequest {
        instance_name: "public".to_owned(),
        blob_digests: vec![root_digest.clone(), leaf_digest],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let mut zf =
        zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap_or_else(|e| panic!("zstd: {e}"));
    zf.write_all(&fmb_req.encode_to_vec())
        .unwrap_or_else(|e| panic!("zstd: {e}"));
    let zf_payload = zf.finish().unwrap_or_else(|e| panic!("zstd: {e}"));
    let mut zf_frame = Vec::with_capacity(5 + zf_payload.len());
    zf_frame.push(1u8);
    zf_frame.extend_from_slice(&(zf_payload.len() as u32).to_be_bytes());
    zf_frame.extend_from_slice(&zf_payload);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header("grpc-encoding", "zstd")
                .body(Body::from(zf_frame))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("zstd fmb: {e}"));
    let (status, body) = grpc_status_and_body(resp).await;
    assert_eq!(status.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("frames: {e:?}"));
    let fmb_resp =
        FindMissingBlobsResponse::decode(frames[0]).unwrap_or_else(|e| panic!("decode fmb: {e}"));
    assert!(fmb_resp.missing_blob_digests.is_empty());

    // 5. Test `ContentAddressableStorage/GetTree` pagination & diamond deduplication!
    let page1_req = GetTreeRequest {
        instance_name: "public".to_owned(),
        root_digest: Some(root_digest.clone()),
        page_size: 2,
        page_token: String::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&page1_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get_tree p1: {e}"));
    let (status, body) = grpc_status_and_body(resp).await;
    assert_eq!(status.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("frames: {e:?}"));
    let mut seen_dirs = Vec::new();
    let mut next_token = String::new();
    for f in frames {
        let r = GetTreeResponse::decode(f).unwrap_or_else(|e| panic!("dec: {e}"));
        seen_dirs.extend(r.directories);
        if !r.next_page_token.is_empty() {
            next_token = r.next_page_token;
        }
    }
    assert_eq!(seen_dirs.len(), 2);
    assert!(!next_token.is_empty());

    let page2_req = GetTreeRequest {
        instance_name: "public".to_owned(),
        root_digest: Some(root_digest),
        page_size: 2,
        page_token: next_token,
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&page2_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get_tree p2: {e}"));
    let (status, body) = grpc_status_and_body(resp).await;
    assert_eq!(status.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("frames: {e:?}"));
    for f in frames {
        let r = GetTreeResponse::decode(f).unwrap_or_else(|e| panic!("dec: {e}"));
        seen_dirs.extend(r.directories);
        assert!(r.next_page_token.is_empty());
    }
    assert_eq!(
        seen_dirs.len(),
        4,
        "4 unique dirs across both pages (diamond deduplicated)"
    );

    // Missing root digest returns gRPC NOT_FOUND (5).
    let missing_req = GetTreeRequest {
        instance_name: "public".to_owned(),
        root_digest: Some(make_proto_digest(b"not-uploaded")),
        page_size: 10,
        page_token: String::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&missing_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get_tree missing: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("5"));

    // 6. Test `GetActionResult` inline flags: `inline_stdout`, `inline_stderr`,
    //    and `inline_output_files`.
    let action_digest = make_proto_digest(b"action-inline-test");
    let update_ar = UpdateActionResultRequest {
        instance_name: "public".to_owned(),
        action_digest: Some(action_digest.clone()),
        action_result: Some(ActionResult {
            output_files: vec![
                OutputFile {
                    path: "out/a.txt".to_owned(),
                    digest: Some(out_a_digest),
                    is_executable: false,
                    contents: Vec::new(),
                    node_properties: None,
                },
                OutputFile {
                    path: "out/b.txt".to_owned(),
                    digest: Some(out_b_digest),
                    is_executable: false,
                    contents: Vec::new(),
                    node_properties: None,
                },
            ],
            output_file_symlinks: Vec::new(),
            output_symlinks: Vec::new(),
            output_directories: Vec::new(),
            output_directory_symlinks: Vec::new(),
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: Some(stdout_digest),
            stderr_raw: Vec::new(),
            stderr_digest: Some(stderr_digest),
            execution_metadata: None,
        }),
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = app
        .clone()
        .oneshot(make_signed_surface_request(
            HttpMethod::POST,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            Some("application/grpc"),
            encode_grpc_frame(&update_ar),
            &token,
            &holder_key,
            Verb::Commit,
            now,
            [0x04; 16],
        ))
        .await
        .unwrap_or_else(|e| panic!("update ar: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    let get_ar = GetActionResultRequest {
        instance_name: "public".to_owned(),
        action_digest: Some(action_digest),
        inline_stdout: true,
        inline_stderr: true,
        inline_output_files: vec!["out/a.txt".to_owned()],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&get_ar)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get ar: {e}"));
    let (status, body) = grpc_status_and_body(resp).await;
    assert_eq!(status.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("frames: {e:?}"));
    let ar = ActionResult::decode(frames[0]).unwrap_or_else(|e| panic!("dec ar: {e}"));
    assert_eq!(ar.stdout_raw, stdout_bytes);
    assert_eq!(ar.stderr_raw, stderr_bytes);
    assert_eq!(ar.output_files[0].path, "out/a.txt");
    assert_eq!(ar.output_files[0].contents, out_a_bytes);
    assert_eq!(ar.output_files[1].path, "out/b.txt");
    assert!(
        ar.output_files[1].contents.is_empty(),
        "unrequested output file must NOT be inlined"
    );
}

#[tokio::test]
async fn pr6_bearer_auth_and_read_only_write_gateway_forwarding() {
    let dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let issuer_key = SigningKey::from_bytes(&[0x75; 32]);
    let holder_key = SigningKey::from_bytes(&[0x76; 32]);
    let now = SystemClock.realtime_secs();
    let token = issue_pr6_token(&issuer_key, &holder_key, Domain::Public, now + 86_400);

    let bearer_rules = vec![
        SurfaceBearerRule {
            token: "rw-bearer-secret".to_owned(),
            subject: "ci-writer".to_owned(),
            domain: Domain::Public,
            surfaces: vec![
                SurfaceId::Nix,
                SurfaceId::Reapi,
                SurfaceId::Oci,
                SurfaceId::Actions,
            ],
            can_read: true,
            can_commit: true,
            oci_repos: Vec::new(),
        },
        SurfaceBearerRule {
            token: "ro-bearer-secret".to_owned(),
            subject: "ci-reader".to_owned(),
            domain: Domain::Public,
            surfaces: vec![SurfaceId::Reapi, SurfaceId::Oci],
            can_read: true,
            can_commit: false,
            oci_repos: Vec::new(),
        },
    ];

    // 1. Start central writable `terraned` write gateway backed by FsStore + BoundedWriterPool.
    let fs_gw = FsStore::open(dir.path()).unwrap_or_else(|e| panic!("fs gw: {e}"));
    let gw_nonces = Arc::new(CounterNonceSource::new([0x41; 8], 1));
    let gw_typed = TypedStore::open_create_only(DynStore(Arc::new(fs_gw)), "", gw_nonces.as_ref())
        .await
        .unwrap_or_else(|e| panic!("gw typed: {e}"));
    let mut gw_cfg = TerranedConfig::new(
        StoreRecord::new([0x75; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    gw_cfg.exposures = vec![
        make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true),
        make_exposure(
            SurfaceKind::Reapi,
            "heads/surface/reapi",
            Domain::Public,
            true,
        ),
        make_exposure(SurfaceKind::Oci, "heads/surface/oci", Domain::Public, true),
    ];
    gw_cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    gw_cfg.surface_bearer_tokens = bearer_rules.clone();
    gw_cfg.writer_pool_size = Some(4);
    let gw_svc = TerranedService::open(
        gw_cfg,
        gw_typed,
        Arc::new(ManualClock::new(now, now)),
        gw_nonces,
    )
    .await
    .unwrap_or_else(|e| panic!("open gw: {e}"));

    let gw_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw local addr: {e}"));
    let gw_app = build_router(gw_svc);
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_app).await;
    });

    // 2. Start read-only zonal sidecar with `--read-only --write-gateway http://<gw_addr>`
    //    opening the SAME FsStore in `OpenMode::ReadOnly` (zero write probes!).
    let fs_ro = FsStore::open(dir.path()).unwrap_or_else(|e| panic!("fs ro: {e}"));
    let ro_typed = TypedStore::open_read_only(DynStore(Arc::new(fs_ro)));
    let mut ro_cfg = TerranedConfig::new(
        StoreRecord::new([0x75; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    ro_cfg.writable = false;
    ro_cfg.read_only = true;
    ro_cfg.write_gateway = Some(format!("http://{gw_addr}"));
    ro_cfg.write_gateway_bearer_token = Some("rw-bearer-secret".to_owned());
    ro_cfg.exposures = vec![
        make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, false),
        make_exposure(
            SurfaceKind::Reapi,
            "heads/surface/reapi",
            Domain::Public,
            false,
        ),
        make_exposure(SurfaceKind::Oci, "heads/surface/oci", Domain::Public, false),
    ];
    ro_cfg.surface_bearer_tokens = bearer_rules;
    let ro_svc = TerranedService::open(
        ro_cfg,
        ro_typed,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x42; 8], 1)),
    )
    .await
    .unwrap_or_else(|e| panic!("open ro: {e}"));
    let ro_app = build_router(ro_svc.clone());

    // 3. Read-only bearer token is rejected on writes (forwarded to write gateway -> PERMISSION_DENIED).
    let blob = b"forwarded-via-write-gateway".to_vec();
    let blob_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &blob));
    let batch_req = BatchUpdateBlobsRequest {
        instance_name: "public".to_owned(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(blob_d.clone()),
            data: blob.clone(),
            compressor: COMPRESSOR_IDENTITY,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = ro_app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(header::AUTHORIZATION, "Bearer ro-bearer-secret")
                .body(Body::from(encode_grpc_frame(&batch_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("ro bearer write: {e}"));
    assert_eq!(
        grpc_status_of(resp).await.as_deref(),
        Some("7"),
        "read-only bearer token must be rejected with PERMISSION_DENIED (7)"
    );

    // 4. Read-write bearer token writes through the read-only sidecar -> forwarded to central write gateway!
    let resp = ro_app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(header::AUTHORIZATION, "Bearer rw-bearer-secret")
                .body(Body::from(encode_grpc_frame(&batch_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("rw bearer write: {e}"));
    assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

    // 5. Read back locally from the read-only sidecar via `BatchReadBlobs` with read-only bearer token!
    let read_req = BatchReadBlobsRequest {
        instance_name: "public".to_owned(),
        digests: vec![blob_d],
        acceptable_compressors: vec![COMPRESSOR_IDENTITY],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let resp = ro_app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(header::AUTHORIZATION, "Bearer ro-bearer-secret")
                .body(Body::from(encode_grpc_frame(&read_req)))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("local read: {e}"));
    let (status, body) = grpc_status_and_body(resp).await;
    assert_eq!(status.as_deref(), Some("0"));
    let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("frames: {e:?}"));
    let br = BatchReadBlobsResponse::decode(frames[0]).unwrap_or_else(|e| panic!("dec br: {e}"));
    assert_eq!(br.responses.len(), 1);
    assert_eq!(br.responses[0].data, blob);

    // 6. Loopback Nix sidecar on the read-only instance transparently forwards unauthenticated
    //    local PUTs to the central write gateway using `write_gateway_bearer_token`!
    let nix_listener = bind_loopback_nix_listener("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind loopback nix: {e}"));
    let nix_addr = nix_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("nix local addr: {e}"));
    let (nix_stop_tx, nix_stop_rx) = tokio::sync::watch::channel(false);
    let nix_task = tokio::spawn(serve_loopback_nix(nix_listener, ro_svc, nix_stop_rx));

    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|e| panic!("reqwest: {e}"));
    let put_log = http
        .put(format!(
            "http://{nix_addr}/log/00000000000000000000000000000008-fwd.drv"
        ))
        .body(b"forwarded build log".to_vec())
        .send()
        .await
        .unwrap_or_else(|e| panic!("fwd put log: {e}"));
    assert_eq!(put_log.status(), StatusCode::OK);

    let get_log = http
        .get(format!(
            "http://{nix_addr}/log/00000000000000000000000000000008-fwd.drv"
        ))
        .send()
        .await
        .unwrap_or_else(|e| panic!("fwd get log: {e}"));
    assert_eq!(get_log.status(), StatusCode::OK);
    assert_eq!(
        get_log
            .bytes()
            .await
            .unwrap_or_else(|e| panic!("log bytes: {e}"))
            .as_ref(),
        b"forwarded build log"
    );

    let _ = nix_stop_tx.send(true);
    let _ = nix_task.await;
    gw_task.abort();
}

#[tokio::test]
async fn pr6_oci_v1_1_content_range_www_auth_range_repo_scoping_mount_link_and_referrers() {
    let issuer_key = SigningKey::from_bytes(&[0x77; 32]);
    let holder_key = SigningKey::from_bytes(&[0x78; 32]);
    let now = 1_700_053_000u64;
    let domain = Domain::Public;
    let token = issue_pr6_token(&issuer_key, &holder_key, domain.clone(), now + 86_400);

    let mut cfg = TerranedConfig::new(
        StoreRecord::new([0x77; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    cfg.public_url = Some("https://registry.example.org".to_owned());
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Oci,
        "heads/surface/oci",
        domain.clone(),
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    cfg.surface_bearer_tokens = vec![
        SurfaceBearerRule {
            token: "oci-all".to_owned(),
            subject: "oci-all-user".to_owned(),
            domain: domain.clone(),
            surfaces: vec![SurfaceId::Oci],
            can_read: true,
            can_commit: true,
            oci_repos: Vec::new(),
        },
        SurfaceBearerRule {
            token: "oci-only-b".to_owned(),
            subject: "oci-b-user".to_owned(),
            domain,
            surfaces: vec![SurfaceId::Oci],
            can_read: true,
            can_commit: true,
            oci_repos: vec!["team/b".to_owned()],
        },
    ];
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x55; 8], 1)),
    )
    .unwrap_or_else(|e| panic!("service: {e}"));
    let app = build_router(svc);

    // 1. Unauthenticated write returns 401 + `WWW-Authenticate: Bearer ...`!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/v2/team/a/blobs/uploads/")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("unauth upload: {e}"));
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www_auth = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        www_auth,
        "Bearer realm=\"https://registry.example.org/v2/token\",service=\"terrane\""
    );

    // 2. Chunked upload with strict `Content-Range` validation (416 on mismatch/retry).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/v2/team/a/blobs/uploads/")
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("start upload: {e}"));
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let upload_loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let chunk1 = b"01234";
    let chunk2 = b"56789abcde";
    let mut full_blob = Vec::new();
    full_blob.extend_from_slice(chunk1);
    full_blob.extend_from_slice(chunk2);
    let full_digest =
        String::from_utf8(OciNames::digest_of(&full_blob)).unwrap_or_else(|e| panic!("utf8: {e}"));

    // Valid first PATCH: Content-Range: 0-4
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PATCH)
                .uri(&upload_loc)
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::CONTENT_RANGE, "0-4")
                .body(Body::from(chunk1.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("patch 1: {e}"));
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        resp.headers()
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("0-4")
    );

    // Duplicate/misaligned retry PATCH (Content-Range: 0-4 when offset is 5) -> 416 with Range: 0-4!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PATCH)
                .uri(&upload_loc)
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::CONTENT_RANGE, "0-4")
                .body(Body::from(chunk1.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("patch mismatch: {e}"));
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp.headers()
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("0-4")
    );

    // Mismatched length PATCH (Content-Range: 5-20 with 10 bytes) -> 416!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PATCH)
                .uri(&upload_loc)
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::CONTENT_RANGE, "5-20")
                .body(Body::from(chunk2.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("patch bad len: {e}"));
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Finalize with valid Content-Range: 5-14
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("{upload_loc}?digest={full_digest}"))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::CONTENT_RANGE, "5-14")
                .body(Body::from(chunk2.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put finalize: {e}"));
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 3. HTTP `Range` on `GET /v2/team/a/blobs/<digest>` -> 206 Partial Content + 416 on invalid range!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/v2/team/a/blobs/{full_digest}"))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::RANGE, "bytes=3-8")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("range get: {e}"));
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes 3-8/15")
    );
    let slice = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(slice.as_ref(), b"345678");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/v2/team/a/blobs/{full_digest}"))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .header(header::RANGE, "bytes=500-600")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("range 416: {e}"));
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes */15")
    );

    // 4. Repo-scoped blob isolation: `team/b` MUST NOT see `team/a`'s blob!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!("/v2/team/b/blobs/{full_digest}"))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("repo isolation: {e}"));
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 5. `MountBlob` source-repo authorization:
    //    `oci-only-b` cannot read `team/a`, so mount falls back to 202 Accepted!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri(format!(
                    "/v2/team/b/blobs/uploads/?mount={full_digest}&from=team/a"
                ))
                .header(header::AUTHORIZATION, "Bearer oci-only-b")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("unauth mount: {e}"));
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    //    `oci-all` CAN read `team/a`, so mount succeeds with 201 Created and makes blob visible in `team/b`!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri(format!(
                    "/v2/team/b/blobs/uploads/?mount={full_digest}&from=team/a"
                ))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("auth mount: {e}"));
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::HEAD)
                .uri(format!("/v2/team/b/blobs/{full_digest}"))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("head mounted: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. Push manifests for paginated `tags/list` (`Link` header) and `referrers?artifactType=...`.
    let base_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": full_digest, "size": 15 },
        "layers": []
    }))
    .unwrap_or_default();
    let subject_digest = String::from_utf8(OciNames::digest_of(&base_manifest))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    for tag in ["v1", "v2", "v3"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::PUT)
                    .uri(format!("/v2/team/a/manifests/{tag}"))
                    .header(header::AUTHORIZATION, "Bearer oci-all")
                    .header(
                        header::CONTENT_TYPE,
                        "application/vnd.oci.image.manifest.v1+json",
                    )
                    .body(Body::from(base_manifest.clone()))
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("put tag {tag}: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // `tags/list?n=2` must return `["v1", "v2"]` and RFC 5988 `Link` header!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri("/v2/team/a/tags/list?n=2")
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("tags list p1: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::LINK)
            .and_then(|v| v.to_str().ok()),
        Some("</v2/team/a/tags/list?n=2&last=v2>; rel=\"next\"")
    );

    // Next page has no `Link` header.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri("/v2/team/a/tags/list?n=2&last=v2")
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("tags list p2: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::LINK).is_none());

    // Push two referrers with distinct `artifactType` values.
    let sbom_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.sbom",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": full_digest, "size": 15 },
        "layers": [],
        "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": subject_digest, "size": base_manifest.len() }
    }))
    .unwrap_or_default();
    let sbom_digest = String::from_utf8(OciNames::digest_of(&sbom_manifest))
        .unwrap_or_else(|e| panic!("utf8: {e}"));
    let sig_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.sig",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": full_digest, "size": 15 },
        "layers": [],
        "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": subject_digest, "size": base_manifest.len() }
    }))
    .unwrap_or_default();
    let sig_digest = String::from_utf8(OciNames::digest_of(&sig_manifest))
        .unwrap_or_else(|e| panic!("utf8: {e}"));

    for (dig, bytes) in [(&sbom_digest, sbom_manifest), (&sig_digest, sig_manifest)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(HttpMethod::PUT)
                    .uri(format!("/v2/team/a/manifests/{dig}"))
                    .header(header::AUTHORIZATION, "Bearer oci-all")
                    .header(
                        header::CONTENT_TYPE,
                        "application/vnd.oci.image.manifest.v1+json",
                    )
                    .body(Body::from(bytes))
                    .unwrap_or_else(|e| panic!("req: {e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("put referrer: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Filtered referrers query returns ONLY the matching artifactType + `OCI-Filters-Applied: artifactType`!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(format!(
                    "/v2/team/a/referrers/{subject_digest}?artifactType=application%2Fvnd.example.sbom"
                ))
                .header(header::AUTHORIZATION, "Bearer oci-all")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("referrers filtered: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("oci-filters-applied")
            .and_then(|v| v.to_str().ok()),
        Some("artifactType")
    );
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    let idx: serde_json::Value =
        serde_json::from_slice(&body).unwrap_or_else(|e| panic!("json: {e}"));
    let manifests = idx["manifests"]
        .as_array()
        .unwrap_or_else(|| panic!("manifests array"));
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0]["digest"].as_str(), Some(sbom_digest.as_str()));
    assert_eq!(
        manifests[0]["artifactType"].as_str(),
        Some("application/vnd.example.sbom")
    );
}

#[tokio::test]
async fn pr6_actions_v2_absolute_sas_urls_range_downloads_and_bearer_auth() {
    let issuer_key = SigningKey::from_bytes(&[0x79; 32]);
    let holder_key = SigningKey::from_bytes(&[0x7a; 32]);
    let now = 1_700_054_000u64;
    let domain = Domain::private_from_str("actions-pr6").unwrap_or_else(|e| panic!("domain: {e}"));
    let token = issue_pr6_token(&issuer_key, &holder_key, domain.clone(), now + 86_400);

    let mut cfg = TerranedConfig::new(
        StoreRecord::new([0x79; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    cfg.public_url = Some("https://cache.example.org".to_owned());
    cfg.exposures = vec![make_exposure(
        SurfaceKind::Actions,
        "heads/surface/actions",
        domain.clone(),
        true,
    )];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    cfg.surface_bearer_tokens = vec![SurfaceBearerRule {
        token: "gh-actions-oidc-jwt".to_owned(),
        subject: "github-runner".to_owned(),
        domain,
        surfaces: vec![SurfaceId::Actions],
        can_read: true,
        can_commit: true,
        oci_repos: Vec::new(),
    }];
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x66; 8], 1)),
    )
    .unwrap_or_else(|e| panic!("service: {e}"));
    let app = build_router(svc);

    let version = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key = "cargo-linux-v1";

    // 1. Twirp `CreateCacheEntry` authenticated solely with `Authorization: Bearer ...`!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer gh-actions-oidc-jwt")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "key": key,
                        "version": version,
                    }))
                    .unwrap_or_default(),
                ))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let create_json: serde_json::Value = serde_json::from_slice(
        &resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes(),
    )
    .unwrap_or_else(|e| panic!("json: {e}"));
    assert_eq!(create_json["ok"].as_bool(), Some(true));
    let upload_url = create_json["signed_upload_url"].as_str().unwrap_or("");
    assert!(
        upload_url.starts_with("https://cache.example.org/_terrane/actions-upload/"),
        "expected absolute SAS upload URL, got `{upload_url}`"
    );
    let upload_path = upload_url
        .strip_prefix("https://cache.example.org")
        .unwrap_or_else(|| panic!("strip prefix"));

    // 2. Upload blocks & namespaced XML BlockList WITHOUT ANY `Authorization` or `Terrane-Proof`!
    let part1 = b"ACTIONS-PART-ONE-";
    let part2 = b"ACTIONS-PART-TWO!";
    let mut expected_archive = Vec::new();
    expected_archive.extend_from_slice(part1);
    expected_archive.extend_from_slice(part2);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("{upload_path}?comp=block&blockid=blk%261"))
                .body(Body::from(part1.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put blk1: {e}"));
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("{upload_path}?comp=block&blockid=blk2"))
                .body(Body::from(part2.to_vec()))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put blk2: {e}"));
    assert_eq!(resp.status(), StatusCode::CREATED);

    let blocklist_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
        "<az:BlockList xmlns:az=\"http://schemas.microsoft.com/azure\">",
        "  <az:Latest attr=\"x\">blk&amp;1</az:Latest>",
        "  <Latest><![CDATA[blk2]]></Latest>",
        "</az:BlockList>"
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("{upload_path}?comp=blocklist"))
                .body(Body::from(blocklist_xml))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put blocklist: {e}"));
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 3. Finalize via Twirp using `Authorization: Bearer ...`!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer gh-actions-oidc-jwt")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "key": key,
                        "version": version,
                        "size_bytes": expected_archive.len(),
                    }))
                    .unwrap_or_default(),
                ))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("finalize: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Request download URL via Twirp with `Bearer` auth -> absolute SAS URL!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::POST)
                .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer gh-actions-oidc-jwt")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "key": key,
                        "version": version,
                        "restore_keys": [],
                    }))
                    .unwrap_or_default(),
                ))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("get download url: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let dl_json: serde_json::Value = serde_json::from_slice(
        &resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes(),
    )
    .unwrap_or_else(|e| panic!("json: {e}"));
    let download_url = dl_json["signed_download_url"].as_str().unwrap_or("");
    assert!(
        download_url.starts_with("https://cache.example.org/_terrane/actions-download/"),
        "expected absolute SAS download URL, got `{download_url}`"
    );
    let download_path = download_url
        .strip_prefix("https://cache.example.org")
        .unwrap_or_else(|| panic!("strip prefix"));

    // 5. Download archive WITHOUT `Authorization` / `Terrane-Proof`, testing HEAD,
    //    HTTP `Range` (206 Partial Content), invalid `Range` (416), and full GET!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::HEAD)
                .uri(download_path)
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("head dl: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(download_path)
                .header(header::RANGE, "bytes=8-16")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("range dl: {e}"));
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 8-16/{}", expected_archive.len()).as_str())
    );
    let partial = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(partial.as_ref(), &expected_archive[8..=16]);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(download_path)
                .header(header::RANGE, "bytes=9999-")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("range 416 dl: {e}"));
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::GET)
                .uri(download_path)
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("full dl: {e}"));
    assert_eq!(resp.status(), StatusCode::OK);
    let full = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect: {e}"))
        .to_bytes();
    assert_eq!(full.as_ref(), expected_archive.as_slice());
}

#[tokio::test]
async fn nix_sidecar_writeback_with_allow_dangling_and_server_side_signing() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    use terrane_config::write_secret_file_atomic;
    use terrane_nar::base32 as nar_base32;
    use terrane_nar::nar::{self as nar_codec, Lit};
    use terrane_nar::narinfo;
    use terrane_nar::store_path::DEFAULT_STORE_DIR;

    let store_dir = TempDir::new().unwrap_or_else(|e| panic!("store tempdir: {e}"));
    let secret_dir = TempDir::new().unwrap_or_else(|e| panic!("secret tempdir: {e}"));
    let issuer_key = SigningKey::from_bytes(&[0x81; 32]);
    let holder_key = SigningKey::from_bytes(&[0x82; 32]);
    let now = SystemClock.realtime_secs();
    let token = issue_pr6_token(&issuer_key, &holder_key, Domain::Public, now + 86_400);

    // Write a standard 64-byte `[seed || pub]` Nix Ed25519 signing key file with mode 0600.
    let nix_seed = [0x93u8; 32];
    let nix_sk = SigningKey::from_bytes(&nix_seed);
    let nix_pk_bytes = nix_sk.verifying_key().to_bytes();
    let mut nix_keypair = Vec::with_capacity(64);
    nix_keypair.extend_from_slice(&nix_seed);
    nix_keypair.extend_from_slice(&nix_pk_bytes);
    let nix_key_path = secret_dir.path().join("cache-signing.sec");
    let nix_key_text = format!(
        "cache.aos.test-1:{}\n",
        BASE64_STANDARD.encode(&nix_keypair)
    );
    write_secret_file_atomic(&nix_key_path, nix_key_text.as_bytes())
        .unwrap_or_else(|e| panic!("write nix signing key: {e}"));

    let bearer_rules = vec![SurfaceBearerRule {
        token: "nix-gw-writer".to_owned(),
        subject: "sidecar-writer".to_owned(),
        domain: Domain::Public,
        surfaces: vec![SurfaceId::Nix],
        can_read: true,
        can_commit: true,
        oci_repos: Vec::new(),
    }];

    // 1. Start central writable gateway with `allowDangling = true` and `nixSigningKeyFile`.
    let fs_gw = FsStore::open(store_dir.path()).unwrap_or_else(|e| panic!("fs gw: {e}"));
    let gw_nonces = Arc::new(CounterNonceSource::new([0x61; 8], 1));
    let gw_typed = TypedStore::open_create_only(DynStore(Arc::new(fs_gw)), "", gw_nonces.as_ref())
        .await
        .unwrap_or_else(|e| panic!("gw typed: {e}"));
    let mut gw_cfg = TerranedConfig::new(
        StoreRecord::new([0x81; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    let mut nix_exp = make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true);
    nix_exp.allow_dangling = true;
    gw_cfg.exposures = vec![nix_exp];
    gw_cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    gw_cfg.surface_bearer_tokens = bearer_rules;
    gw_cfg.nix_signing_key_file = Some(nix_key_path.to_string_lossy().into_owned());
    let gw_svc = TerranedService::open(
        gw_cfg,
        gw_typed,
        Arc::new(ManualClock::new(now, now)),
        gw_nonces,
    )
    .await
    .unwrap_or_else(|e| panic!("open gw: {e}"));

    let gw_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = gw_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("gw addr: {e}"));
    let gw_app = build_router(gw_svc);
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_app).await;
    });

    // 2. Start read-only sidecar #1 with `--loopback-nix-listener` + `--write-gateway`.
    let fs_ro1 = FsStore::open_read_only(store_dir.path()).unwrap_or_else(|e| panic!("fs1: {e}"));
    let ro1_typed = TypedStore::open_read_only(DynStore(Arc::new(fs_ro1)));
    let mut ro1_cfg = TerranedConfig::new(
        StoreRecord::new([0x81; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    ro1_cfg.writable = false;
    ro1_cfg.read_only = true;
    ro1_cfg.write_gateway = Some(format!("http://{gw_addr}"));
    ro1_cfg.write_gateway_bearer_token = Some("nix-gw-writer".to_owned());
    ro1_cfg.exposures = vec![make_exposure(
        SurfaceKind::Nix,
        "heads/surface/nix",
        Domain::Public,
        false,
    )];
    let ro1_svc = TerranedService::open(
        ro1_cfg,
        ro1_typed,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x62; 8], 1)),
    )
    .await
    .unwrap_or_else(|e| panic!("open ro1: {e}"));
    let ro1_listener = bind_loopback_nix_listener("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ro1: {e}"));
    let ro1_addr = ro1_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("ro1 addr: {e}"));
    let (ro1_stop_tx, ro1_stop_rx) = tokio::sync::watch::channel(false);
    let ro1_task = tokio::spawn(serve_loopback_nix(ro1_listener, ro1_svc, ro1_stop_rx));

    // 3. Start read-only sidecar #2 sharing the same FsStore.
    let fs_ro2 = FsStore::open_read_only(store_dir.path()).unwrap_or_else(|e| panic!("fs2: {e}"));
    let ro2_typed = TypedStore::open_read_only(DynStore(Arc::new(fs_ro2)));
    let mut ro2_cfg = TerranedConfig::new(
        StoreRecord::new([0x81; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    ro2_cfg.writable = false;
    ro2_cfg.read_only = true;
    ro2_cfg.exposures = vec![make_exposure(
        SurfaceKind::Nix,
        "heads/surface/nix",
        Domain::Public,
        false,
    )];
    let ro2_svc = TerranedService::open(
        ro2_cfg,
        ro2_typed,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x63; 8], 1)),
    )
    .await
    .unwrap_or_else(|e| panic!("open ro2: {e}"));
    let ro2_listener = bind_loopback_nix_listener("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ro2: {e}"));
    let ro2_addr = ro2_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("ro2 addr: {e}"));
    let (ro2_stop_tx, ro2_stop_rx) = tokio::sync::watch::channel(false);
    let ro2_task = tokio::spawn(serve_loopback_nix(
        ro2_listener,
        ro2_svc.clone(),
        ro2_stop_rx,
    ));

    // 4. Upload a derivation output whose `References:` includes an external base store path
    //    absent from the cache through read-only sidecar #1.
    let canonical_nar = nar_codec::encode(&Lit::File {
        executable: true,
        contents: b"#!/nix/store/11111111111111111111111111111111-base-sh/bin/sh\necho hi\n"
            .to_vec(),
    });
    let nar_sha = sha256_hash(&canonical_nar);
    let nar_hash_b32 =
        String::from_utf8(nar_base32::encode(&nar_sha)).unwrap_or_else(|e| panic!("b32: {e}"));
    let store_hash = "22222222222222222222222222222222";
    let store_path = format!("/nix/store/{store_hash}-overlay-app-1.0");
    let external_ref_base = "11111111111111111111111111111111-base-sh";
    let narinfo_body = format!(
        "StorePath: {store_path}\n\
         URL: nar/{nar_hash_b32}.nar\n\
         Compression: none\n\
         FileHash: sha256:{nar_hash_b32}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: {}\n\
         References: {external_ref_base}\n",
        canonical_nar.len(),
        canonical_nar.len(),
    );

    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|e| panic!("reqwest: {e}"));
    let put_nar = http
        .put(format!("http://{ro1_addr}/nar/{nar_hash_b32}.nar"))
        .body(canonical_nar.clone())
        .send()
        .await
        .unwrap_or_else(|e| panic!("put nar: {e}"));
    assert_eq!(put_nar.status(), StatusCode::OK);

    let put_info = http
        .put(format!("http://{ro1_addr}/{store_hash}.narinfo"))
        .body(narinfo_body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("put narinfo: {e}"));
    assert_eq!(
        put_info.status(),
        StatusCode::OK,
        "allowDangling=true must admit external base references without 409 Conflict"
    );

    // 5. Refresh read-only sidecar #2 from shared FsStore and fetch `.narinfo` + `.nar.zst`.
    ro2_svc
        .refresh_from_store()
        .await
        .unwrap_or_else(|e| panic!("refresh ro2: {e}"));

    let get_info = http
        .get(format!("http://{ro2_addr}/{store_hash}.narinfo"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("get narinfo: {e}"));
    assert_eq!(get_info.status(), StatusCode::OK);
    let served_narinfo = get_info
        .bytes()
        .await
        .unwrap_or_else(|e| panic!("narinfo bytes: {e}"));
    let served_str =
        std::str::from_utf8(&served_narinfo).unwrap_or_else(|e| panic!("narinfo utf8: {e}"));
    assert!(
        served_str.contains("Compression: zstd\n"),
        "expected Compression: zstd in served narinfo:\n{served_str}"
    );
    assert!(
        served_str.contains(&format!("URL: nar/{nar_hash_b32}.nar.zst\n")),
        "expected zstd URL in served narinfo:\n{served_str}"
    );

    let (parsed_info, _facts) = narinfo::read(DEFAULT_STORE_DIR, &served_narinfo)
        .unwrap_or_else(|e| panic!("parse served narinfo: {e:?}"));
    let sigs = narinfo::values(narinfo::KEY_SIG, &parsed_info.lines);
    assert_eq!(
        sigs.len(),
        1,
        "expected one server-generated Sig line in narinfo:\n{served_str}"
    );
    let sig_str = std::str::from_utf8(&sigs[0]).unwrap_or_else(|e| panic!("sig utf8: {e}"));
    let (sig_name, sig_b64) = sig_str
        .split_once(':')
        .unwrap_or_else(|| panic!("sig missing colon: {sig_str}"));
    assert_eq!(sig_name, "cache.aos.test-1");
    let sig_raw = BASE64_STANDARD
        .decode(sig_b64)
        .unwrap_or_else(|e| panic!("decode sig b64: {e}"));
    let sig_arr: [u8; 64] = sig_raw
        .as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("expected 64-byte signature"));
    let fp = narinfo::fingerprint(DEFAULT_STORE_DIR, &parsed_info.lines)
        .unwrap_or_else(|| panic!("fingerprint"));
    let vk = VerifyingKey::from_bytes(&nix_pk_bytes).unwrap_or_else(|e| panic!("vk: {e}"));
    vk.verify(&fp, &Signature::from_bytes(&sig_arr))
        .unwrap_or_else(|e| panic!("Ed25519 signature verification failed: {e}"));

    let get_nar_zst = http
        .get(format!("http://{ro2_addr}/nar/{nar_hash_b32}.nar.zst"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("get nar.zst: {e}"));
    assert_eq!(get_nar_zst.status(), StatusCode::OK);
    let zst_bytes = get_nar_zst
        .bytes()
        .await
        .unwrap_or_else(|e| panic!("zst bytes: {e}"));
    let decompressed = zstd::stream::decode_all(std::io::Cursor::new(zst_bytes.as_ref()))
        .unwrap_or_else(|e| panic!("decompress zst: {e}"));
    assert_eq!(decompressed, canonical_nar);

    let _ = ro1_stop_tx.send(true);
    let _ = ro2_stop_tx.send(true);
    let _ = ro1_task.await;
    let _ = ro2_task.await;
    gw_task.abort();
}

#[tokio::test]
async fn nix_allow_dangling_false_rejects_missing_reference_with_409() {
    use terrane_nar::base32 as nar_base32;
    use terrane_nar::nar::{self as nar_codec, Lit};

    let issuer_key = SigningKey::from_bytes(&[0x85; 32]);
    let holder_key = SigningKey::from_bytes(&[0x86; 32]);
    let now = 1_700_054_000u64;
    let token = issue_pr6_token(&issuer_key, &holder_key, Domain::Public, now + 86_400);

    let mut cfg = TerranedConfig::new(
        StoreRecord::new([0x85; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    // Default `allow_dangling = false` must enforce closed closure.
    let nix_exp = make_exposure(SurfaceKind::Nix, "heads/surface/nix", Domain::Public, true);
    assert!(!nix_exp.allow_dangling);
    cfg.exposures = vec![nix_exp];
    cfg.exposure_bundles = all_surface_bundles(&token, &holder_key);
    cfg.surface_bearer_tokens = vec![SurfaceBearerRule {
        token: "nix-closed-writer".to_owned(),
        subject: "closed-writer".to_owned(),
        domain: Domain::Public,
        surfaces: vec![SurfaceId::Nix],
        can_read: true,
        can_commit: true,
        oci_repos: Vec::new(),
    }];
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x64; 8], 1)),
    )
    .unwrap_or_else(|e| panic!("svc: {e}"));
    let app = build_router(svc);

    let canonical_nar = nar_codec::encode(&Lit::File {
        executable: false,
        contents: b"needs external dep".to_vec(),
    });
    let nar_hash_b32 = String::from_utf8(nar_base32::encode(&sha256_hash(&canonical_nar)))
        .unwrap_or_else(|e| panic!("b32: {e}"));
    let store_hash = "33333333333333333333333333333333";
    let narinfo_body = format!(
        "StorePath: /nix/store/{store_hash}-closed-check\n\
         URL: nar/{nar_hash_b32}.nar\n\
         Compression: none\n\
         FileHash: sha256:{nar_hash_b32}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash_b32}\n\
         NarSize: {}\n\
         References: 44444444444444444444444444444444-missing-dep\n",
        canonical_nar.len(),
        canonical_nar.len(),
    );

    let put_nar = app
        .clone()
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("/nar/{nar_hash_b32}.nar"))
                .header(header::AUTHORIZATION, "Bearer nix-closed-writer")
                .body(Body::from(canonical_nar))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put nar: {e}"));
    assert_eq!(put_nar.status(), StatusCode::OK);

    let put_info = app
        .oneshot(
            Request::builder()
                .method(HttpMethod::PUT)
                .uri(format!("/{store_hash}.narinfo"))
                .header(header::AUTHORIZATION, "Bearer nix-closed-writer")
                .body(Body::from(narinfo_body))
                .unwrap_or_else(|e| panic!("req: {e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("put narinfo: {e}"));
    assert_eq!(
        put_info.status(),
        StatusCode::CONFLICT,
        "allowDangling=false must reject dangling reference with 409 Conflict"
    );
}

#[tokio::test]
async fn nix_signing_key_file_with_insecure_0644_permissions_fails_closed() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let key_path = dir.path().join("insecure-nix.sec");
    let seed = [0x99u8; 32];
    let text = format!("cache.insecure-1:{}\n", BASE64_STANDARD.encode(seed));
    std::fs::write(&key_path, text.as_bytes()).unwrap_or_else(|e| panic!("write key: {e}"));
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
        .unwrap_or_else(|e| panic!("chmod 0644: {e}"));

    let issuer_key = SigningKey::from_bytes(&[0x87; 32]);
    let mut cfg = TerranedConfig::new(
        StoreRecord::new([0x87; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store record: {e}")),
        vec![issuer_key.verifying_key().to_bytes().to_vec()],
    );
    cfg.nix_signing_key_file = Some(key_path.to_string_lossy().into_owned());

    let err = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(1_700_055_000, 1_700_055_000)),
        Arc::new(CounterNonceSource::new([0x65; 8], 1)),
    )
    .err()
    .unwrap_or_else(|| panic!("expected mode 0644 nixSigningKeyFile to fail closed"));
    let msg = err.to_string();
    assert!(
        msg.contains("0644") || msg.contains("insecure"),
        "expected insecure permissions error, got: {msg}"
    );
}
